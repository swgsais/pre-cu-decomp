# Runs originals and their rebuilt copies side by side on made-up memory (recomp/difftest/difftest.cpp).
#
#   python tools/python/difftest.py run <original.exe> <list of addresses> <name>
#   python tools/python/difftest.py show <name> [mem|pop|one|eax] [--all]
#
# The DLL and its map are copied to build/dt/dll first, so a new link can run at the same time.
# Results: build/dt/<name>.tsv. "decided" means that both sides came back without a fault for at least one
# of the inputs. A difference is a reason to read both bodies, no difference is not a proof.
import collections, concurrent.futures, ctypes, os, re, shutil, struct, subprocess, sys

DLL = os.environ.get('DT_DLL', 'build/recomp_stl/Release/swgrecomp')   # without .dll
PAIRS = os.environ.get('DT_PAIRS', 'build/hooks/pairs.txt')
OUT = 'build/dt/'
WORKERS, PARTS = 12, 72
# the original's start-up table and heap functions (0.0.119.798)
INIT, INIT_COUNT = 0x0184D004, 26339
NEW = 'AC1580,AC15C0,AC15E0,AC1600,AC1620,131F6E4,12EA770,409B90'
DELETE = 'AC1640,AC1660,AC1680,AC16A0,131F5FB,131DE49'
DELETE_NODE = '12EA920'
OUR_NEW = ['??2@YAPAXI@Z', '??2@YAPAXIPBDH@Z', '??2@YAPAXIW4MemoryManagerNotALeak@@@Z', '??_U@YAPAXI@Z',
           '??_U@YAPAXIPBDH@Z', '_malloc', '?allocate@?$__node_alloc@$00$0A@@_STL@@SAPAXI@Z',
           '?_M_allocate@?$__node_alloc@$00$0A@@_STL@@CAPAXI@Z',
           # where the allocator is inlined: an empty pool asks this one
           '?_S_refill@?$__node_alloc@$00$0A@@_STL@@CAPAXI@Z']
OUR_POOL = '?_S_free_list@?$__node_alloc@$00$0A@@_STL@@0RCRAV_Node_alloc_obj@2@C'
OUR_DELETE = ['??3@YAXPAX@Z', '??3@YAXPAXPBDH@Z', '??_V@YAXPAX@Z', '??_V@YAXPAXPBDH@Z', '??3@YAXPAXI@Z',
              '??_V@YAXPAXI@Z', '_free', '_atexit', '__onexit', '??0?$_Node_Alloc_Lock@$00$0A@@_STL@@QAE@XZ',
              '??1?$_Node_Alloc_Lock@$00$0A@@_STL@@QAE@XZ']
# the runtime's data for a thread: who makes it, who fills it, and the locale and code page it starts with
PTD = ['?internal_get_ptd_head_slow@@YAPAU__acrt_ptd@@XZ', '?construct_ptd@@YAXQAU__acrt_ptd@@QAPAU__crt_locale_data@@@Z',
       '___acrt_current_locale_data', '___acrt_initial_locale_data', '___acrt_current_multibyte_data', '___acrt_initial_multibyte_data']
# the encoded pointer to the application's maths error routine, and the value it is encoded with
MATH = ['?user_matherr@@3V?$dual_state_global@P6AHPAU_exception@@@Z@__crt_state_management@@A', '___security_cookie']
# where the runtime gives up and ends the process; counted as a throw
ENDS = ['_abort', '_terminate', '__invoke_watson', '___report_gsfailure', '___report_rangecheckfailure', '__purecall']
OUR_DELETE_NODE = ['?deallocate@?$__node_alloc@$00$0A@@_STL@@SAXPAXI@Z',
                   '?_M_deallocate@?$__node_alloc@$00$0A@@_STL@@CAXPAXI@Z']


def load_map(path):
    """symbol -> offset from the image base"""
    names, base = {}, 0
    for line in open(path, encoding='latin1'):
        if not base:
            m = re.search(r'Preferred load address is ([0-9a-f]+)', line)
            base = int(m[1], 16) if m else 0
        m = re.match(r'\s*000[1-3]:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', line)
        if m:
            names.setdefault(m[1], int(m[2], 16) - base)
    return names


def load_pairs():
    return {l.split()[0][2:]: l.split()[1] for l in open(PAIRS)}


def compare(original, trials, name, extra={}):
    """one result row for each (address, symbol), in the same order; None where the DLL does not have the symbol"""
    os.makedirs(OUT + 'dll', exist_ok=True)
    for ext in ('.dll', '.map'):
        shutil.copy(DLL + ext, OUT + 'dll/swgrecomp' + ext)
    at = load_map(OUT + 'dll/swgrecomp.map')
    table = lambda symbols: ','.join('%X' % at[s] for s in symbols if s in at)
    env = dict(os.environ, DT_ORG='%X' % INIT, DT_ORGN=str(INIT_COUNT), DT_CPY='%X' % at['___xc_a'],
               DT_CPYN=str((at['___xc_z'] - at['___xc_a']) // 4), DT_ORGNEW=NEW, DT_ORGDEL=DELETE,
               DT_CPYNEW=table(OUR_NEW), DT_CPYDEL=table(OUR_DELETE),
               DT_ORGCAST='131E6F1', DT_CPYCAST=table(['___RTDynamicCast']), DT_ORGNODE=DELETE_NODE, DT_CPYNODE=table(OUR_DELETE_NODE),
               DT_CPYPOOL=table([OUR_POOL]), DT_ORGTHROW='131EC55,1320814', DT_CPYTHROW=table(['__CxxThrowException@8'] + ENDS))
    if all(x in at for x in MATH):
        env['DT_CPYMATH'] = table(MATH)
    if all(x in at for x in PTD):
        env.update(DT_CPYPTD=table(PTD), DT_CPYCALLOC=table(['__calloc_base']), DT_CPYTIME=table(['__time32']),
                   DT_CPYTIME64=table(['__time64']), DT_CPYLOCK=table(['___acrt_lock', '___acrt_unlock']))
    present = [i for i, (_, u) in enumerate(trials) if u in at]
    work = ['%s %X' % (trials[i][0], at[trials[i][1]]) + (';' + extra[trials[i][0]] if extra.get(trials[i][0]) else '') for i in present]
    print('functions', len(work), 'of', len(trials))
    tool, original, dll = map(os.path.abspath, ('build/difftest.exe', original, OUT + 'dll/swgrecomp.dll'))

    def part(i):
        f, queue, rows, restarts, no_start = '%s%s_%02d' % (OUT, name, i), work[i::PARTS], [], 0, 0
        while queue:
            if os.path.exists(f + '.tsv'):
                os.remove(f + '.tsv')                # never read the rows of an earlier process again
            open(f + '.txt', 'w').write('\n'.join(queue) + '\n')
            code = subprocess.run([tool, original, dll, f + '.txt', f + '.tsv'], env=env, stdout=subprocess.DEVNULL,
                                  creationflags=0x4000 | 0x08000000).returncode     # low priority, no window
            if not os.path.exists(f + '.tsv'):       # died in the start-up tables, before the first function
                no_start += 1
                if no_start > 5:
                    side, where = struct.unpack('<2I', open(f + '.tsv.at', 'rb').read())
                    raise SystemExit('does not start: %X in the %s routine %X' % (
                        code & 0xFFFFFFFF, ('original', 'copied')[side], where))
                continue
            got = [l.rstrip('\n').split('\t') for l in open(f + '.tsv')][1:]
            got = [r for r in got if len(r) == 11]
            rows += got
            queue = queue[len(got):]
            side, seed = struct.unpack('<2I', open(f + '.tsv.at', 'rb').read())
            if queue and code:                       # the function took the process with it: next one
                rows.append([queue[0].split()[0]] + ['0'] * 6 + ['process ended %X in the %s, seed %d' % (
                    code & 0xFFFFFFFF, ('original', 'copy')[side - 2], seed), '0', '0', '0'])
                queue, restarts = queue[1:], restarts + 1
            elif queue:
                raise SystemExit('stopped early without an error in ' + f)
        return rows, restarts

    with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
        parts = list(pool.map(part, range(PARTS)))
    print('restarts', sum(n for _, n in parts))
    result = [None] * len(trials)
    for i, (rows, _) in enumerate(parts):
        mine = present[i::PARTS]
        assert len(rows) == len(mine) and all(r[0].upper() == trials[k][0].upper() for r, k in zip(rows, mine))
        for r, k in zip(rows, mine):
            result[k] = r
    return result


def run(original, wanted, name):
    pairs = load_pairs()
    addresses = [l.strip() for l in open(wanted) if l.strip()]
    rows = sorted(r for r in compare(original, [(v, pairs.get(v)) for v in addresses], name) if r)
    open(OUT + name + '.tsv', 'w').write('\n'.join('\t'.join(r) for r in rows) + '\n')
    count = collections.Counter(('decided' if int(r[1]) else 'open',) + tuple(
        label for i, label in ((3, 'mem'), (4, 'pop'), (5, 'one'), (6, 'eax')) if int(r[i])) for r in rows)
    for k, n in count.most_common():
        print(n, *k)


def full(symbol):
    buffer = ctypes.create_string_buffer(8000)
    ctypes.WinDLL('dbghelp').UnDecorateSymbolName(symbol.encode(), buffer, 8000, 0)
    return buffer.value.decode('latin1')


def result_kind(symbol):
    """void functions and destructors leave junk in eax, bool ones only set al"""
    if symbol.startswith('??1'):
        return 'void'
    text = re.sub(r'^(static|virtual) ', '', re.sub(r'^(public|protected|private): ', '', full(symbol)))
    return 'void' if text.startswith('void __') else 'bool' if text.startswith('bool __') else 'value'


def show(name, only, everything):
    pairs, groups = load_pairs(), collections.defaultdict(list)
    for line in open(OUT + name + '.tsv'):
        r = line.rstrip('\n').split('\t')
        symbol = pairs.get(r[0])
        if not symbol:
            continue
        kinds = [label for i, label in ((3, 'mem'), (4, 'pop'), (5, 'one')) if int(r[i])]
        if int(r[6]) and result_kind(symbol) != 'void':
            m = re.search(r'eax (\w+) and (\w+)', r[7])
            if not (result_kind(symbol) == 'bool' and m and m[1][-2:] == m[2][-2:]):
                kinds.append('eax')
        if not kinds or only and only not in kinds or not everything and r[1] == '0':
            continue
        m = re.match(r'\?+\$?([^@]+)@+\??\$?(\w*)', symbol)
        groups[' '.join(kinds), (m[0] if m else symbol)[:46]].append((r[0], r[7]))
    for (kinds, short), found in sorted(groups.items(), key=lambda g: (g[0][0], -len(g[1]))):
        print(len(found), kinds, short, found[0][0], found[0][1][:90])


if __name__ == '__main__':
    if sys.argv[1] == 'run':
        run(*sys.argv[2:5])
    else:
        rest = [a for a in sys.argv[3:] if a != '--all']
        show(sys.argv[2], rest[0] if rest else '', '--all' in sys.argv)
