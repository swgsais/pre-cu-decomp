#!/usr/bin/env python3
"""Mark registry rows as reconstructed for units that were added to the tree after the bulk marks.

A `named` row becomes `reconstructed` when its lineage path is one of the given units and the
unit's object file in the library defines a function of that name. The name match says that we
have source for it, not that the source matches the target: the static checks decide that.

usage: mark_units.py <swgclient_recomp.lib> <file with unit paths, src/...> [--apply]
"""
import collections
import csv
import datetime
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_safety as H
from gen_hooks import nkey, undecorate


def members(path):
    """archive members with long names resolved"""
    d, o, names = open(path, 'rb').read(), 8, b''
    while o + 60 <= len(d):
        name, size = d[o:o + 16].decode('latin1').rstrip(), int(d[o + 48:o + 58])
        body = d[o + 60:o + 60 + size]
        o += 60 + size + (size & 1)
        if name == '//':
            names = body
        elif name.startswith('/') and name[1:].isdigit():
            k = int(name[1:])
            yield names[k:names.index(b'\0', k)].decode('latin1'), body
        elif name not in ('/', ''):
            yield name.rstrip('/'), body


def main():
    lib, listing = sys.argv[1:3]
    units = [u.strip() for u in open(listing) if u.strip()]
    bystem = {os.path.basename(u)[:-4].lower(): u for u in units}
    have = collections.defaultdict(set)
    for m, body in members(lib):
        u = bystem.get(os.path.splitext(m.replace('\\', '/').split('/')[-1])[0].lower())
        p = H.parse_obj(body) if u else None
        if not p:
            continue
        secs, syms = p
        for s in syms:
            if s and s[2] > 0 and s[0].startswith('?') and secs[s[2] - 1][1] & H.IMAGE_SCN_CNT_CODE:
                n = undecorate(s[0])
                if n:
                    if n.endswith("::`scalar deleting destructor'"):
                        n = n[:-len("`scalar deleting destructor'")] + 'deleting_destructor'
                    have[u].add(nkey(n))
    reg = os.path.join('symbols', 'functions.csv')
    raw = open(reg, encoding='utf-8', newline='').read()
    nl = '\r\n' if '\r\n' in raw[:300] else '\n'
    rows = list(csv.DictReader(raw.splitlines()))
    tally = collections.Counter()
    today = datetime.date.today().isoformat()
    for r in rows:
        u = 'src/' + r['lineage'].rsplit(':', 1)[0]
        if r['status'] != 'named' or u not in have:
            continue
        if nkey(r['name']) not in have[u]:
            tally['no symbol'] += 1
            continue
        tally['marked'] += 1
        parts = u.split('/')
        r.update(status='reconstructed', unit=u, area=r['area'] or parts[parts.index('library') + 1],
                 evidence=(r['evidence'] + ';' if r['evidence'] else '') + 'reconstructed:' + today)
    print('units in library', len(have), 'of', len(units), dict(tally))
    if '--apply' in sys.argv:
        with open(reg, 'w', encoding='utf-8', newline='') as f:
            w = csv.DictWriter(f, rows[0].keys(), lineterminator=nl)
            w.writeheader()
            w.writerows(rows)


if __name__ == '__main__':
    main()
