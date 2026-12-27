#!/usr/bin/env python3
"""Pair the overloads that differ only in `const`, or where only one of ours is virtual.

What hook_overload_pairs.py and hook_overload_match.py leave over is mostly of two kinds:
  * `T *getX()` and `const T *getX() const`: the two bodies are the same code, so which of the
    original's two functions gets which of ours makes no difference to what runs. They are
    paired in address order against the order of the decorated names.
  * a virtual function with an inline forwarder of the same name (`pack(ByteStream *)` and
    `pack(ByteStream &)`): the original has the virtual one.
Rows the earlier tools paired are left alone.

usage: hook_const_pairs.py <libsyms.txt> <out.tsv>   (run from the repository root)
"""
import collections, csv, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_hooks import undecorate, nkey, plain_ctor


def is_virtual(sym):
    return re.search(r'@@[EMU][A-D]E', sym) is not None


def shape(sym):
    s = undecorate(sym, 0) or sym
    s = re.sub(r'\b(const|public:|private:|protected:|virtual|class|struct|__ptr64)\b:?', '', s)
    return re.sub(r'(public|private|protected):|\s', '', s)


def main():
    syms = {l.split()[1] for l in open(sys.argv[1]) if re.match(r'\s+[0-9A-F]{5,8} \?', l)}
    by = collections.defaultdict(set)
    for s in syms:
        n = undecorate(s)
        if n:
            by[nkey(plain_ctor(n))].add(s)
    reg = collections.defaultdict(list)
    for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8')):
        if r['status'] == 'reconstructed':
            reg[nkey(r['name'])].append(r['va'])
    used_va, used_sym = set(), set()
    for f in ('pair_manual', 'overload_pairs', 'overload_match'):
        for l in open('data/recomp/%s.tsv' % f, encoding='utf-8').read().splitlines()[1:]:
            c = l.split('\t')
            used_va.add(int(c[0], 16)); used_sym.add(c[1])
    for l in open('data/recomp/call_pairs.tsv', encoding='utf-8').read().splitlines()[1:]:
        c = l.split('\t')
        used_va.add(int(c[0], 16)); used_sym.add(c[1])
    out, n = [], collections.Counter()
    for name, vas in reg.items():
        left = sorted(by.get(name, set()) - used_sym)
        todo = sorted(v for v in vas if int(v, 16) not in used_va)
        if not todo or not left or (len(by[name]) == 1 and len(vas) == 1):
            continue
        virt = [s for s in left if is_virtual(s)]
        if len(todo) == 1 and len(left) == 1:
            n['one left, not checked'] += 1   # the earlier tools refused it: leave it alone
        elif len(todo) == 1 and len(virt) == 1:
            out.append((todo[0], virt[0], 'virtual')); n['virtual'] += 1
        elif len({shape(s) for s in left}) == 1 and len(todo) <= len(left):
            for v, s in zip(todo, left):
                out.append((v, s, 'differs only in const')); n['const'] += 1
        else:
            n['left'] += len(todo)
    with open(sys.argv[2], 'w', encoding='utf-8', newline='\n') as f:
        f.write('va\tsymbol\tevidence\n')
        for row in sorted(out):
            f.write('\t'.join(row) + '\n')
    print(dict(n))


if __name__ == '__main__':
    main()
