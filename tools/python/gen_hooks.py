#!/usr/bin/env python3
"""Generate the hook table for the hybrid client (P2).

Maps registry rows with status `reconstructed` to the symbol the recompiled library
defines for them, matched by undecorated qualified name. Only names unique in both the
registry and the library are emitted; overloads are left for signature matching.

Symbols the library references but does not define (code that exists only in the
original image) are bound to their ORIGINAL address when the registry names them
uniquely; otherwise they become trap stubs that log the name and exit, so a run shows
exactly which function still has to be located.

usage: gen_hooks.py <libsyms.txt> <function-inventory.tsv> [--log build/msvc.log] [--out build/hooks]
  libsyms.txt : dumpbin /linkermember:1 output for swgclient_recomp.lib
  inventory   : <raw-exports>/function-inventory.tsv (sizes), kept outside the repo
  --safe      : hook_safety.py output; hook only these symbols
  --log       : msvc.log of a link with unresolved externals (second pass)
output: <out>/hooks_table.obj  (i386 COFF), hooks_report.txt, unresolved.txt
"""
import collections, csv, ctypes, os, re, struct, sys

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
_dh = ctypes.WinDLL('dbghelp')
NUL = bytes(1)


def undecorate(sym, flags=0x1000):
    buf = ctypes.create_string_buffer(4096)
    ok = _dh.UnDecorateSymbolName(sym.encode(), buf, 4096, flags)
    return buf.value.decode('latin1') if ok else None


IMPORT_SLOT = 1 << 40     # flag on a bound address: it is an import table slot, not code


def nkey(name):
    """Registry names and undecorated symbols differ in spacing (`> >`, ` *`) and in how the
    wide character type is spelled; compare them without those differences."""
    return name.replace(' ', '').replace('unsignedshort', 'char16_t')


def plain_ctor(name):
    """dbghelp writes the constructor of a template class as `X<T>::X<T>` (and `~X<T>`); the
    registry writes `X<T>::X`. Drop the arguments from the last part."""
    if not name.endswith('>'):
        return name
    depth, i = 0, len(name) - 1
    while i >= 0:
        depth += (name[i] == '>') - (name[i] == '<')
        if depth == 0:
            break
        i -= 1
    head, args = name[:i], name[i:]
    if '::' not in head:
        return name
    owner, last = head.rsplit('::', 1)
    if owner.endswith(last.lstrip('~') + args):
        return head
    return name


def write_coff(path, hooks, bound, unbound):
    """.data=[count,(va,&replacement)...]; .text=stubs; .rdata=names for trap stubs."""
    n = len(hooks)
    data = bytearray(struct.pack('<I', n))
    for va, _, _ in hooks:
        data += struct.pack('<II', va, 0)
    syms, strtab = [], bytearray(4)

    def name_field(nm):
        if len(nm) <= 8:
            return nm.encode().ljust(8, NUL)
        off = len(strtab)
        strtab.extend(nm.encode() + NUL)
        return struct.pack('<II', 0, off)

    def add_sym(nm, value, sect, cls=2):
        syms.append(name_field(nm) + struct.pack('<IhHBB', value, sect, 0, cls, 0))
        return len(syms) - 1

    add_sym('_swg_hook_table', 0, 1)
    drelocs = bytearray()
    for i, (_, sym, _) in enumerate(hooks):
        idx = add_sym(sym, 0, 0)
        drelocs += struct.pack('<IIH', 4 + i * 8 + 4, idx, 6)  # IMAGE_REL_I386_DIR32
    assert n < 65535

    text, trelocs, rdata = bytearray(), bytearray(), bytearray()
    unres_idx = add_sym('_swg_unresolved', 0, 0)
    rd_idx = add_sym('.rdata_names', 0, 3, 3)
    for sym, va in bound:
        add_sym(sym, len(text), 2)
        if va & IMPORT_SLOT:
            text += bytes([0xFF, 0x25]) + struct.pack('<I', va & ~IMPORT_SLOT)  # jmp [original's import slot]
        else:
            text += bytes([0x68]) + struct.pack('<I', va) + bytes([0xC3])      # push va; ret
    for sym, shown in unbound:
        add_sym(sym, len(text), 2)
        off = len(rdata)
        rdata += shown.encode('latin1', 'replace')[:200] + NUL
        text += bytes([0x68]) + struct.pack('<I', off)                     # push .rdata+off
        trelocs += struct.pack('<IIH', len(text) - 4, rd_idx, 6)
        text += bytes([0xE8]) + struct.pack('<i', -4)                      # call _swg_unresolved
        trelocs += struct.pack('<IIH', len(text) - 4, unres_idx, 20)       # IMAGE_REL_I386_REL32
        text += bytes([0xCC])
    assert len(trelocs) // 10 < 65535

    strtab[0:4] = struct.pack('<I', len(strtab))
    raw = 20 + 40 * 3
    d_off = raw
    dr_off = d_off + len(data)
    t_off = dr_off + len(drelocs)
    tr_off = t_off + len(text)
    r_off = tr_off + len(trelocs)
    sym_off = r_off + len(rdata)
    hdr = struct.pack('<HHIIIHH', 0x14C, 3, 0, sym_off, len(syms), 0, 0)

    def sec(nm, size, off, roff, nr, ch):
        return struct.pack('<8sIIIIIIHHI', nm, 0, 0, size, off, roff, 0, nr, 0, ch)

    secs = (sec(b'.data', len(data), d_off, dr_off, n, 0xC0300040)
            + sec(b'.text', len(text), t_off, tr_off, len(trelocs) // 10, 0x60300020)
            + sec(b'.rdata', len(rdata), r_off, 0, 0, 0x40300040))
    with open(path, 'wb') as f:
        f.write(hdr + secs + bytes(data) + bytes(drelocs) + bytes(text) + bytes(trelocs)
                + bytes(rdata) + b''.join(syms) + bytes(strtab))


def unresolved_from_log(log):
    found = set()
    # C++ names come as "undecorated text" (decorated), C names bare. The undecorated text can
    # hold parentheses of its own (a function-pointer parameter), so anchor on the quotes.
    pat = re.compile(r'unresolved external symbol (?:"[^"]*" \(([^)\s]+)\)|([^\s"]+))')
    for line in open(log, errors='replace'):
        m = pat.search(line)
        if m:
            if m[1]:
                found.add(m[1])
            # bare C names are left out: most are data (import pointers, GUIDs) and a code stub
            # in their place would be read as a pointer. hook_trap_check reports hooks that reach one.
    return sorted(found)


def arg(name):
    if name in sys.argv:
        return sys.argv[sys.argv.index(name) + 1]
    return None


def main():
    out = arg('--out') or os.path.join(REPO, 'build', 'hooks')
    log = arg('--log')
    safe_file = arg('--safe')
    safe = set(open(safe_file).read().split()) if safe_file else None
    pos = [a for i, a in enumerate(sys.argv[1:], 1)
           if not a.startswith('--') and sys.argv[i - 1] not in ('--out', '--log', '--safe')]
    libsyms, inv = pos[0], pos[1]
    os.makedirs(out, exist_ok=True)

    sizes = {}
    with open(inv, encoding='utf-8') as f:
        for r in csv.DictReader(f, delimiter='\t'):
            sizes[int(r['entry'], 16)] = int(r['size'])
    # functions the Ghidra inventory does not have (kind `unlisted`)
    with open(os.path.join(REPO, 'data', 'target', 'functions.csv'), encoding='utf-8') as f:
        for r in csv.DictReader(f):
            sizes.setdefault(int(r['va'], 16), int(r['size']))

    # A function shorter than the 5-byte jump can still be hooked when every byte from its end
    # to va+5 is the linker's filler (0x90 in this image, or 0xCC) and no other function starts
    # there. Observed 2026-12-26: 1,146 of 1,147 rebuilt functions of one to four bytes have that
    # room (functions are aligned to 16 bytes). hook_tiny_check.py compares their bytes.
    room = set()
    exe = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(inv))), 'inputs',
                       'SwgClient_r-0.0.119.798.exe')
    if os.path.exists(exe):
        import bisect
        img = open(exe, 'rb').read()
        pe = struct.unpack_from('<I', img, 0x3C)[0]
        nsec, optsz = struct.unpack_from('<H', img, pe + 6)[0], struct.unpack_from('<H', img, pe + 20)[0]
        base = struct.unpack_from('<I', img, pe + 24 + 28)[0]
        sec = pe + 24 + optsz                       # first section: .text
        vsz, rva, rawsz, rawptr = struct.unpack_from('<IIII', img, sec + 8)
        starts = sorted(sizes)
        for va, sz in sizes.items():
            if 0 < sz < 5 and base + rva <= va and va + 5 <= base + rva + rawsz:
                i = bisect.bisect_right(starts, va)
                o = va - base - rva + rawptr
                if (i == len(starts) or starts[i] >= va + 5) and all(c in (0x90, 0xCC) for c in img[o + sz:o + 5]):
                    room.add(va)

    # C functions have no C++ name to match; pair_manual.tsv may name them (_gensock_connect@12)
    pm = os.path.join(REPO, 'data', 'recomp', 'pair_manual.tsv')
    cnames = {l.split('\t')[1] for l in open(pm, encoding='utf-8').read().splitlines()[1:]
              if l.count('\t') and l.split('\t')[1][:1] == '_'} if os.path.exists(pm) else set()
    syms = [l.split()[1] for l in open(libsyms) if re.match(r'\s+[0-9A-F]{5,8} \?', l)
            or re.match(r'\s+[0-9A-F]{5,8} _', l) and l.split()[1] in cnames]
    # instances copied from the build without inlining (coff_subset.py) are only paired by
    # uninlined_pairs.tsv: a name alone would pick the wrong overload
    ip = os.path.join(out, 'inst_symbols.txt')
    inst = set(open(ip).read().split()) if os.path.exists(ip) else set()
    byname = collections.defaultdict(list)
    for s in syms:
        n = undecorate(s) if s not in inst else None
        if n:
            # the registry calls the compiler's deleting destructor `X::deleting_destructor`
            if n.endswith("::`scalar deleting destructor'") and s.startswith('??_G'):
                n = n[:-len("`scalar deleting destructor'")] + 'deleting_destructor'
            byname[nkey(plain_ctor(n))].append(s)

    allrows = collections.defaultdict(list)
    with open(os.path.join(REPO, 'symbols', 'functions.csv'), encoding='utf-8') as f:
        for r in csv.DictReader(f):
            allrows[nkey(r['name'])].append(r)
    reg = [r for rows in allrows.values() for r in rows if r['status'] == 'reconstructed']
    rc = collections.Counter(nkey(r['name']) for r in reg)

    deny_libs = set()
    dl = os.path.join(REPO, 'data', 'recomp', 'hook_deny_libs.txt')
    if os.path.exists(dl):
        deny_libs = {l.strip() for l in open(dl) if l.strip() and not l.startswith('#')}

    deny_classes = set()
    dc = os.path.join(REPO, 'data', 'recomp', 'hook_deny_classes.txt')
    if os.path.exists(dc):
        deny_classes = {l.strip() for l in open(dc) if l.strip() and not l.startswith('#')}

    def in_denied_class(row):
        return '::' in row['name'] and row['name'].split('::')[0] in deny_classes

    def in_denied_lib(row):
        parts = (row['unit'] or '').split('/')
        return 'library' in parts and parts[parts.index('library') + 1] in deny_libs

    # overloads paired by argument bytes (hook_overload_pairs.py): original va -> library symbol
    ovl = {}
    manual = {}   # pair_manual.tsv rows: symbol -> original va
    # pair_manual.tsv: hand-placed pairs, one evidence note per row. They win over the computed ones.
    # overload_match.tsv (hook_overload_match.py) pairs what argument bytes cannot tell apart, by
    # the texts, functions and data both sides refer to. The surer lists come first and win.
    for op in (os.path.join(REPO, 'data', 'recomp', 'pair_manual.tsv'),
               os.path.join(REPO, 'data', 'recomp', 'overload_pairs.tsv'),
               os.path.join(REPO, 'data', 'recomp', 'line_pairs.tsv'),   # hook_line_pairs.py
               os.path.join(REPO, 'data', 'recomp', 'overload_match.tsv'),
               os.path.join(REPO, 'data', 'recomp', 'const_pairs.tsv'),   # hook_const_pairs.py
               os.path.join(REPO, 'data', 'recomp', 'body_pairs.tsv'),   # hook_body_pairs.py
               os.path.join(REPO, 'data', 'recomp', 'stl_pairs.tsv'),   # hook_stl_pairs.py
               os.path.join(REPO, 'data', 'recomp', 'uninlined_pairs.tsv')):   # hook_uninlined_pairs.py
      if os.path.exists(op):
        have = set(syms)
        for line in open(op, encoding='utf-8').read().splitlines()[1:]:
            c = line.split('\t')
            if len(c) >= 2 and c[1] in have:
                ovl.setdefault(int(c[0], 16), c[1])
                if op.endswith('pair_manual.tsv'):
                    manual[c[1]] = int(c[0], 16)

    # a class with a second base gets a small piece `sub ecx, N; jmp deleting destructor` per base.
    # The registry calls it `X::deleting_destructor_adjustor`; class and N name exactly one symbol.
    thunks = collections.defaultdict(list)
    for s in syms:
        m = re.match(r'\?\?_[EG](.+)@@[GOW](\d|[A-P]+@)AEPAXI@Z$', s)
        if m:
            k = 0
            for ch in m[2].rstrip('@'):
                k = k * 16 + ord(ch) - 65 if ch.isalpha() else int(ch) + 1
            n = undecorate('??_G' + m[1] + '@@UAEPAXI@Z') or ''
            thunks[nkey(n.replace("::`scalar deleting destructor'", '')), k].append(s)
    if os.path.exists(exe):
        for r in reg:
            if r['name'].endswith('::deleting_destructor_adjustor'):
                va = int(r['va'], 16)
                b = img[va - base - rva + rawptr:][:6]
                k = b[2] if b[:2] == bytes([0x83, 0xE9]) else struct.unpack_from('<I', b, 2)[0] if b[:2] == bytes([0x81, 0xE9]) else None
                c = thunks.get((nkey(r['name'][:-len('::deleting_destructor_adjustor')]), k), [])
                if len(c) == 1:
                    ovl.setdefault(va, c[0])

    # functions of unnamed namespaces, told apart by their source file (hook_unit_pairs.py)
    up = os.path.join(REPO, 'data', 'recomp', 'unit_pairs.tsv')
    if os.path.exists(up):
        have, taken = set(syms), set(ovl.values())
        for line in open(up, encoding='utf-8').read().splitlines()[1:]:
            c = line.split('\t')
            if len(c) >= 2 and c[1] in have and c[1] not in taken:
                ovl.setdefault(int(c[0], 16), c[1])

    # pairs found by call-site votes (hook_call_pairs.py): kind `hook` resolves a registry row like
    # an overload pair, `reverse` only sends calls to the original, `bind` is for symbols the
    # library does not define
    callrev, callbind = {}, {}
    cp = os.path.join(REPO, 'data', 'recomp', 'call_pairs.tsv')
    if os.path.exists(cp):
        have = set(syms)
        for line in open(cp, encoding='utf-8').read().splitlines()[1:]:
            c = line.split('\t')
            if len(c) < 3:
                continue
            if c[2] == 'bind':
                callbind[c[1]] = int(c[0], 16)
            elif c[1] in manual or int(c[0], 16) in manual.values():
                continue   # a hand-placed pair wins over call-site votes
            elif c[1] in have:
                if c[2] == 'hook':
                    ovl.setdefault(int(c[0], 16), c[1])
                else:
                    callrev[c[1]] = int(c[0], 16)

    # a hand-placed pair for a symbol the library does not define (its source is not in the build)
    # binds the unresolved reference to the original, like a call-site `bind` row, and wins over it
    op = os.path.join(REPO, 'data', 'recomp', 'pair_manual.tsv')
    if os.path.exists(op):
        have = set(syms)
        for line in open(op, encoding='utf-8').read().splitlines()[1:]:
            c = line.split('\t')
            if len(c) >= 2 and c[1] not in have:
                callbind[c[1]] = int(c[0], 16)

    # a hand-placed pair on a row that is only named still sends calls to the original
    regvas = {int(r['va'], 16) for r in reg}
    for sym, va in manual.items():
        if va not in regvas:
            callrev[sym] = va

    # every rebuilt function with exactly one registry row and one library symbol; hook_safety.py
    # treats these as boundaries, and the DLL sends the ones that are not hooked back to the original
    with open(os.path.join(out, 'pairs.txt'), 'w') as f:
        for r in reg:
            c = byname.get(nkey(r['name']))
            if int(r['va'], 16) in ovl and int(r['va'], 16) in sizes:
                f.write('%s %s\n' % (r['va'], ovl[int(r['va'], 16)]))
            elif c and len(c) == 1 and rc[nkey(r['name'])] == 1 and int(r['va'], 16) in sizes:
                f.write('%s %s\n' % (r['va'], c[0]))
        # rows that are only named, with a strong name: never hooked, but a call into the rebuilt
        # copy can still be sent to the original (inline library helpers such as the STLport allocator)
        for name, rows in allrows.items():
            r = rows[0]
            c = byname.get(name)
            if (len(rows) == 1 and c and len(c) == 1 and r['status'] in ('named', 'source-matched')
                    and r['confidence'] in ('strong', 'confirmed') and int(r['va'], 16) in sizes):
                f.write('%s %s\n' % (r['va'], c[0]))
        for sym, va in sorted(callrev.items()):
            if va in sizes:
                f.write('0x%08X %s\n' % (va, sym))
    if '--pairs-only' in sys.argv:
        return

    hooks, skipped = [], collections.Counter()
    why = []                                    # (va, name, reason) of every row that is not hooked
    for r in reg:
        c = byname.get(nkey(r['name']))
        va = int(r['va'], 16)
        reason = None
        if not c and va not in ovl:
            reason = 'no-symbol'
        elif va not in ovl and (len(c) > 1 or rc[nkey(r['name'])] > 1):
            reason = 'ambiguous-overload'
        elif va not in sizes:
            reason = 'not-in-inventory'
        elif in_denied_lib(r):
            reason = 'denied-library'
        elif in_denied_class(r):
            reason = 'denied-class'
        elif safe is not None and (ovl.get(va) or c[0]) not in safe:
            reason = 'unsafe-touches-recompiled-globals'
        elif sizes[va] < 5 and va not in room:
            reason = 'smaller-than-5-bytes'
        if reason:
            skipped[reason] += 1
            why.append((r['va'], r['name'], reason, r['unit']))
        else:
            hooks.append((va, ovl.get(va) or c[0], r['name']))
    hooks.sort()

    bound, unbound, report = [], [], collections.Counter()
    imports = {}
    im = os.path.join(REPO, 'data', 'recomp', 'import_map.tsv')
    if os.path.exists(im):
        for line in open(im, encoding='utf-8').read().splitlines()[1:]:
            c = line.split('\t')
            imports[c[0]] = int(c[1], 16)
    if log:
        defined = set(syms)
        # accumulate across runs: once stubs exist, a later link no longer reports them
        acc = os.path.join(out, 'unresolved_symbols.txt')
        known = set(open(acc).read().split()) if os.path.exists(acc) else set()
        known |= set(unresolved_from_log(log))
        with open(acc, 'w') as fh:
            for k in sorted(known):
                fh.write(k + chr(10))
        for sym in sorted(known):
            if sym in defined:                  # the library does define it; the first link saw it too early
                report['defined-in-lib'] += 1
                continue
            if sym in imports:                  # the original imports it: go through its slot
                bound.append((sym, imports[sym] | IMPORT_SLOT))
                report['bound-to-import'] += 1
                continue
            full = undecorate(sym, 0) or sym
            if '(' not in full:                 # data symbol: the registry has no data VAs yet
                report['data-symbol'] += 1
                continue
            if sym in callbind:
                bound.append((sym, callbind[sym]))
                report['bound-by-call-sites'] += 1
                continue
            rows = allrows.get(nkey(undecorate(sym) or ''), [])
            if len(rows) == 1:
                bound.append((sym, int(rows[0]['va'], 16)))
                report['bound-to-original'] += 1
            else:
                unbound.append((sym, full))
                report['trap-ambiguous' if rows else 'trap-not-in-registry'] += 1

    write_coff(os.path.join(out, 'hooks_table.obj'), hooks, bound, unbound)
    with open(os.path.join(out, 'unresolved.txt'), 'w') as f:
        for _, full in unbound:
            f.write(full + '\n')
    with open(os.path.join(out, 'hooks_symbols.txt'), 'w') as f:
        for va, sym, n in hooks:
            f.write('0x%08X %s' % (va, sym) + chr(10))
    with open(os.path.join(out, 'hooks_skipped.tsv'), 'w', encoding='utf-8') as f:
        f.write('va\tname\treason\tunit\n')
        for row in why:
            f.write('\t'.join(row) + '\n')
    with open(os.path.join(out, 'hooks_report.txt'), 'w') as f:
        f.write('hooks %d\nskipped %s\nunresolved %s\n' % (len(hooks), dict(skipped), dict(report)))
        for va, _, n in hooks:
            f.write('0x%08X %s\n' % (va, n))
    print('hooks', len(hooks), dict(skipped), '| unresolved', dict(report))


if __name__ == '__main__':
    main()
