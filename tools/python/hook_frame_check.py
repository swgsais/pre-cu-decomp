# Library pairs whose original has an exception frame although others of the same family do not (or the other way
# round). All `clear` of a tree have none; 146 originals named `clear` had one, because they were destructors.
# usage: hook_frame_check.py <original.exe> <swgrecomp.dll>       (reads the hook table and pairs in build/hooks and the DLL's map)
import collections, re, sys

import pefile

from difftest import load_map


def frame(code):
    i = code[:14].find(b'\x6a\xff')                          # push -1, push handler
    return 0 <= i < 11 and code[i + 2] == 0x68


def family(symbol):
    m = re.match(r'(\?\?[0-9A-Z_]\w?|\?\?\$[^@]*?@|\?[^@]+@)', symbol)
    c = re.search(r'@\?\$(\w+)@|^\?\?\w\w?\?\$(\w+)@', symbol)
    return m[0] if m else symbol[:12], (c and (c[1] or c[2])) or ''


original = pefile.PE(sys.argv[1], fast_load=True)
image, base = original.get_memory_mapped_image(), original.OPTIONAL_HEADER.ImageBase
copy = pefile.PE(sys.argv[2], fast_load=True).get_memory_mapped_image()
at = load_map(sys.argv[2][:-4] + '.map')
groups = collections.defaultdict(lambda: collections.defaultdict(list))
table = {line.split()[0] for line in open('build/hooks/hooks_symbols.txt')}
for line in open('build/hooks/pairs.txt'):
    va, symbol = line.split()
    if va in table and '@_STL@@' in symbol and symbol in at:
        a, b = int(va, 16) - base, at[symbol]
        groups[family(symbol)][frame(image[a:a + 14]), frame(copy[b:b + 14])].append(va)
for name, kinds in sorted(groups.items(), key=lambda g: -sum(map(len, g[1].values()))):
    # the same copy shape with both original shapes is what a wrong name looks like
    for ours in (False, True):
        with_, without = kinds.get((True, ours), []), kinds.get((False, ours), [])
        if with_ and without:
            print('%s %s copy %s: original with a frame %d (%s), without %d (%s)' % (
                *name, 'with' if ours else 'without', len(with_), ' '.join(with_[:3]), len(without), ' '.join(without[:3])))
