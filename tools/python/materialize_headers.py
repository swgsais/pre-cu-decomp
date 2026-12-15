#!/usr/bin/env python3
"""Materialize the headers that recomp units need from the lineage tree into src/.

Walks the #include closure of every unit in recomp/units.cmake. An include
that does not resolve inside src/ is looked up in the lineage tree
(config/base.lock.json) and copied to the same relative path under src/, so
the recompile builds from this repository alone. Also writes
recomp/includes.cmake with the include directories found under src/.

usage: materialize_headers.py <lineage-root> [--dry-run]
       (<lineage-root> holds src/, e.g. <lineage-root>)
"""
import os, re, shutil, sys, collections

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
SRC = os.path.join(REPO, 'src')
INC = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]', re.M)


SKIP = ('compile/', '.git/')
# Third-party trees the client never builds against; their private headers
# (libFLAC float.h, memory.h, ...) would shadow the compiler's own.
EXCLUDE_DIRS = ('external/3rd/library/juce', 'external/3rd/library/qt',
                # DirectX 9 stub headers from the x64 port; the Windows SDK supplies dinput.h/ddraw.h.
                'external/3rd/library/directx9')


def dir_priority(d):
    """Search order: engine and game libraries, then our external libraries, then third party."""
    d = d.lower()
    rank = 0 if d.startswith(('engine/', 'game/')) else 1 if d.startswith('external/ours/') else 2
    return (rank, d)
# Standard C/C++ and platform headers: always the compiler's/SDK's, never the lineage's.
STD_HEADERS = set('''algorithm array assert.h atomic bitset cassert cctype cerrno cfloat climits clocale cmath
complex condition_variable csetjmp csignal cstdarg cstddef cstdint cstdio cstdlib cstring ctime ctype.h cwchar
cwctype deque errno.h exception float.h fstream functional hash_map hash_set iomanip ios iosfwd iostream istream
iterator limits limits.h list locale locale.h malloc.h map math.h memory memory.h mutex new new.h numeric ostream
queue random set setjmp.h signal.h sstream stack stdarg.h stddef.h stdexcept stdint.h stdio.h stdlib.h streambuf
string string.h thread time.h tuple type_traits typeinfo unordered_map unordered_set utility valarray vector
wchar.h windows.h winsock.h winsock2.h objbase.h tchar.h mbstring.h process.h io.h direct.h crtdbg.h search.h
excpt.h share.h fcntl.h conio.h dos.h'''.split())


def index_tree(root):
    """lower-case relative path -> real relative path, for every file under root."""
    idx = {}
    for d, subs, files in os.walk(root):
        rel_d = os.path.relpath(d, root).replace('\\', '/')
        rel_d = '' if rel_d == '.' else rel_d + '/'
        if rel_d.startswith(SKIP) or '/build/' in '/' + rel_d or '/.git/' in '/' + rel_d:
            subs[:] = []
            continue
        for f in files:
            idx[(rel_d + f).lower()] = rel_d + f
    return idx


def include_dirs(idx):
    """include/public, include/private and bare include dirs that hold files."""
    out = set()
    for rel in idx.values():
        if rel.lower().startswith(EXCLUDE_DIRS):
            continue
        parts = rel.split('/')
        for i, part in enumerate(parts[:-1]):
            if part == 'include':
                nxt = parts[i + 1] if i + 1 < len(parts) - 1 else None
                out.add('/'.join(parts[:i + 2]) if nxt in ('public', 'private') else '/'.join(parts[:i + 1]))
                break
    return sorted(out)


def vcxproj_dirs(root):
    """AdditionalIncludeDirectories of every .vcxproj under root, as paths relative to root."""
    out = set()
    pat = re.compile(r'<AdditionalIncludeDirectories>([^<]*)<')
    for d, subs, files in os.walk(root):
        subs[:] = [s for s in subs if s not in ('.git', 'compile')]
        for f in files:
            if not f.lower().endswith('.vcxproj'):
                continue
            text = open(os.path.join(d, f), errors='ignore').read()
            for group in pat.findall(text):
                for item in group.split(';'):
                    item = item.strip().replace('\\', '/')
                    if not item or '$(' in item or '%(' in item:
                        continue
                    rel = os.path.relpath(os.path.normpath(os.path.join(d, item)), root).replace('\\', '/')
                    if not rel.startswith('..') and os.path.isdir(os.path.join(root, rel)):
                        out.add(rel)
    return out


def lookup(idx, rel):
    rel = os.path.normpath(rel).replace('\\', '/')
    if rel.startswith('..'):
        return None
    return idx.get(rel.lower())


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    dry = '--dry-run' in sys.argv
    if len(args) != 1:
        sys.exit(__doc__)
    lin_src = os.path.join(args[0], 'src')
    units = re.findall(r'"\$\{DECOMP_SRC\}/([^"]+)"', open(os.path.join(REPO, 'recomp', 'units.cmake')).read())

    ours, theirs = index_tree(SRC), index_tree(lin_src)
    proj_dirs = vcxproj_dirs(lin_src)
    dirs = sorted((d for d in set(include_dirs(theirs)) | set(include_dirs(ours)) | proj_dirs
                   if not d.lower().startswith(EXCLUDE_DIRS)), key=dir_priority)
    copied, missing = [], collections.Counter()
    seen = set()

    def resolve(name, cur_dir):
        cands = [os.path.join(cur_dir, name)] + [os.path.join(d, name) for d in dirs]
        for c in cands:
            r = lookup(ours, c)
            if r:
                return r
        for c in cands:
            r = lookup(theirs, c)
            if r:
                dst = os.path.join(SRC, r)
                if not dry:
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    shutil.copyfile(os.path.join(lin_src, r), dst)
                ours[r.lower()] = r
                copied.append(r)
                return r
        return None

    stack = list(units)
    while stack:
        rel = stack.pop()
        if rel in seen:
            continue
        seen.add(rel)
        path = os.path.join(SRC, rel) if os.path.isfile(os.path.join(SRC, rel)) else os.path.join(lin_src, rel)
        try:
            text = open(path, errors='ignore').read()
        except OSError:
            continue
        for _, name in INC.findall(text):
            if name.lower() in STD_HEADERS or name.lower().startswith('sys/'):
                continue
            r = resolve(name, os.path.dirname(rel))
            if r:
                stack.append(r)
            else:
                missing[name] += 1

    have = {os.path.dirname(r).lower() for r in ours.values()}
    proj_dirs = {d for d in proj_dirs if not d.lower().startswith(EXCLUDE_DIRS)}
    used = {d for d in proj_dirs if any(h == d.lower() or h.startswith(d.lower() + '/') for h in have)}
    dirs = sorted((d for d in set(include_dirs(ours)) | used if not d.lower().startswith(EXCLUDE_DIRS)),
                  key=dir_priority)
    if not dry:
        with open(os.path.join(REPO, 'recomp', 'includes.cmake'), 'w', newline='\n') as f:
            f.write('# Generated by tools/python/materialize_headers.py. Do not edit.\n')
            f.write('set(RECOMP_INCLUDE_DIRS\n')
            for d in dirs:
                f.write('  "${DECOMP_SRC}/%s"\n' % d)
            f.write(')\n')
    print('units %d, files walked %d, headers copied %d, include dirs %d, unresolved %d'
          % (len(units), len(seen), len(copied), len(dirs), len(missing)))
    for name, n in missing.most_common(40):
        print('  unresolved %4d %s' % (n, name))


if __name__ == '__main__':
    main()
