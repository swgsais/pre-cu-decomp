#!/usr/bin/env python3
"""Follow symbol names through a change of a base typedef.

The hand-made tables name our functions by decorated symbol. When a typedef such as uint32 changes
its base type, every decorated name that holds it changes too, although the function is the same.
This replaces a name that the library no longer has by the one name that differs from it only in
int/long, unsigned int/unsigned long or char/signed char. A name with no such partner, or with more
than one, is left alone and listed.

usage: hook_rename_syms.py <libsyms.txt> <table.tsv>...
"""
import re
import sys


def key(n):
    # MSVC codes: C signed char, D char, H int, I unsigned int, J long, K unsigned long
    return re.sub(r'[CD]', 'D', n.translate(str.maketrans('JK', 'HI')))


def main():
    names = set(re.findall(r'\?[^\s"]+', open(sys.argv[1], encoding='latin-1').read()))
    by = {}
    for n in names:
        by.setdefault(key(n), []).append(n)
    for path in sys.argv[2:]:
        s = open(path, encoding='utf-8', newline='').read()
        moved, lost = 0, []
        for n in sorted(set(re.findall(r'(?m)(?:^|\t)(\?[^\t\r\n]+)', s)), key=len, reverse=True):
            if n in names:
                continue
            c = by.get(key(n), [])
            if len(c) == 1:
                s = re.sub(r'(?m)(^|\t)' + re.escape(n) + r'(?=[\t\r\n]|$)', lambda m: m.group(1) + c[0], s)
                moved += 1
            else:
                lost.append(n)
        open(path, 'w', encoding='utf-8', newline='').write(s)
        print('%s: %d renamed, %d not in the library' % (path, moved, len(lost)))
        for n in lost[:10]:
            print('   ', n[:150])


if __name__ == '__main__':
    main()
