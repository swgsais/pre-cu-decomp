"""Symbols of ours that are matched with more than one original function.

One function of the source is one function in the original, so at most one of
the addresses can be right. A copy per source file (a static or an unnamed
namespace) has its own symbol in our build and does not show up here.

usage: hook_double_check.py [pairs.txt] [hooks_symbols.txt]
"""
import collections
import sys


def main():
    pairs = sys.argv[1] if len(sys.argv) > 1 else 'build/hooks/pairs.txt'
    table = sys.argv[2] if len(sys.argv) > 2 else 'build/hooks/hooks_symbols.txt'
    members = {l.split()[0].upper() for l in open(table)}
    names = {}
    for line in open('symbols/functions.csv', encoding='utf-8'):
        va, _, rest = line.partition(',')
        names[va.upper()] = rest[:70]
    groups = collections.defaultdict(list)
    for line in open(pairs):
        va, symbol = line.split()[:2]
        if va.upper() not in groups[symbol]:
            groups[symbol].append(va.upper())
    bad = {s: v for s, v in groups.items() if len(v) > 1}
    print('symbols with more than one original', len(bad))
    for symbol, addresses in sorted(bad.items(), key=lambda x: x[1]):
        print(symbol[:140])
        for va in addresses:
            print('   ', va, 'in table' if va in members else 'not in table', names.get(va, ''))


if __name__ == '__main__':
    main()
