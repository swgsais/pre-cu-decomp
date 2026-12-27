#!/usr/bin/env python3
"""Pair functions of unnamed namespaces by their name and source file.

usage: hook_unit_pairs.py <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

The registry writes a function of an unnamed namespace with its bare name, and several files may
have one with the same name. The object file that defines the symbol tells them apart: a row and a
symbol are paired when the name without the unnamed namespace, together with the source file, is
unique on both sides. Also finds functions that two files define in named namespaces of one name.
"""
import collections, csv, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_safety as H
from gen_hooks import undecorate, nkey, plain_ctor


def long_names(path):
    data, pos = open(path, 'rb').read(), 8
    while pos + 60 <= len(data):
        size = int(data[pos + 48:pos + 58])
        if data[pos:pos + 16].strip() == b'//':
            return data[pos + 60:pos + 60 + size]
        pos += 60 + size + (size & 1)
    return b''


LONG = long_names(sys.argv[1])
ANON = "`anonymousnamespace'::"
sym = collections.defaultdict(set)
for member, body in H.members(sys.argv[1]):
    p = H.parse_obj(body)
    if not p:
        continue
    if member.startswith('/') and member[1:].isdigit():
        o = int(member[1:])
        member = re.split(rb'[\0\n]', LONG[o:o + 512])[0].decode('latin1')
    obj = re.split(r'[\\/]', member)[-1].rsplit('.', 1)[0].lower()
    for s in p[1]:
        if s and s[2] > 0 and s[4] == 2 and s[0].startswith('?') and '?A0x' in s[0]:
            n = undecorate(s[0])
            if not n:
                continue
            if n.endswith("::`scalar deleting destructor'") and s[0].startswith('??_G'):
                n = n[:-len("`scalar deleting destructor'")] + 'deleting_destructor'
            n = nkey(plain_ctor(n))
            n = re.sub('A0x[0-9a-f]{8}::', ANON, n)   # dbghelp writes back-referenced ones like this
            if ANON in n:
                sym[n.replace(ANON, ''), obj].add(s[0])
rows = collections.defaultdict(list)
for r in csv.DictReader(open('symbols/functions.csv', encoding='utf-8')):
    if r['status'] == 'reconstructed':
        rows[nkey(r['name']), os.path.basename(r['unit']).rsplit('.', 1)[0].lower()].append(r['va'])
st = collections.Counter()
with open(sys.argv[2], 'w', encoding='utf-8', newline='') as f:
    f.write('va\tsymbol\tevidence\n')
    for k, vas in sorted(rows.items(), key=lambda x: x[1]):
        if k not in sym:
            continue
        if len(vas) > 1 or len(sym[k]) > 1:
            st['several'] += 1
            continue
        st['paired'] += 1
        f.write('%s\t%s\tname and source file\n' % (vas[0], next(iter(sym[k]))))
print(dict(st))
