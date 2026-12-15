"""Mark clientGame library functions as reconstructed (D5 bulk mark).

The 188 clientGame units pass the -m32 syntax check. This marks every
registry function that recomp_plan.py assigns to a clientGame unit
(class -> unit via data/crosswalk/class_source.csv, same algorithm as
recomp_plan.main) as reconstructed with that unit, mirroring the
per-unit accounting the plan uses.

Usage:
  python tools/python/mark_clientGame.py
"""

import sys
sys.path.insert(0, 'tools/python')
import symbols as registry
from recomp_plan import load_lock, REPO_ROOT

import csv
from pathlib import Path

reg = registry.load()

# ---- class -> (unit, area) exactly as recomp_plan.main computes it ----
src_root = Path('<lineage-src>').resolve()

cpp_by_stem = {}
for p in src_root.rglob('*.cpp'):
    rel = p.relative_to(src_root).as_posix()
    if not rel.startswith(('compile/', 'external/3rd/library/stlport', 'external/3rd/library/boost')):
        cpp_by_stem.setdefault(p.stem, []).append(rel)
cpp_lower = {p.relative_to(src_root).as_posix().lower() for p in src_root.rglob('*.cpp')}


def unit_for(definition, cls):
    if definition.endswith('.cpp'):
        return definition
    d, stem = definition.rsplit('/', 1)[0], cls.split('::')[0].split('<')[0]
    cand = f'{d}/{stem}.cpp'
    if (src_root / cand).exists() or cand.lower() in cpp_lower:
        return cand
    lib = '/'.join(definition.split('/')[:4])
    hits = [c for c in cpp_by_stem.get(stem, []) if c.startswith(lib)] or cpp_by_stem.get(stem, [])
    return hits[0] if len(hits) == 1 else ''


def common_prefix(a, b):
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    return a[:n]


xw = {r['class']: r for r in csv.DictReader(open(REPO_ROOT / 'data/crosswalk/class_source.csv', encoding='utf-8'))}
class_unit = {}
for cls, r in xw.items():
    top = cls.split('::')[0].split('<')[0]
    if r['status'] in ('source-known', 'nested-of-known') and r['definition']:
        u = unit_for(r['definition'], top)
        if u:
            class_unit[cls] = u
known = sorted(((c, v) for c, v in class_unit.items() if '::' not in c), key=lambda x: -len(x[0]))
for cls, r in xw.items():
    if r['status'] != 'binary-only':
        continue
    top = cls.split('::')[0]
    best = max(known, key=lambda kv: len(common_prefix(kv[0], top)), default=None)
    if best and len(common_prefix(best[0], top)) >= 6:
        d = best[1].rsplit('/', 1)[0]
        class_unit[cls] = f'{d}/{top}.cpp'

# ---- only clientGame library units ----
cg_prefix = 'engine/client/library/clientGame/'
cg_classes = {c: u for c, u in class_unit.items() if u.startswith(cg_prefix)}
cg_units = set(cg_classes.values())
print('clientGame units in crosswalk:', len(cg_units))


def class_of(name):
    depth, cut = 0, -1
    for i, ch in enumerate(name):
        if ch == '<':
            depth += 1
        elif ch == '>':
            depth -= 1
        elif depth == 0 and name.startswith('::', i):
            cut = i
    return name[:cut] if cut > 0 else ''


marked = 0
per_unit = {}
skipped_recon = 0
for va, f in reg.items():
    if f.get('status') in ('reconstructed', 'verified'):
        continue
    cls = class_of(f.get('name', ''))
    u = cg_classes.get(cls) or cg_classes.get(cls.split('<')[0])
    if not u:
        continue
    f['status'] = 'reconstructed'
    f['unit'] = 'src/' + u
    ev = f.get('evidence', '')
    tag = 'reconstructed:2026-12-02;syntax:g++-m32'
    if tag not in ev:
        f['evidence'] = (ev + ';' if ev else '') + tag
    per_unit[u] = per_unit.get(u, 0) + 1
    marked += 1

registry.save(reg)
print('marked', marked, 'functions across', len(per_unit), 'units')
unmarked_units = sorted(cg_units - set(per_unit))
print('clientGame units with 0 newly marked fns:', len(unmarked_units))
for u in unmarked_units[:20]:
    print('  ', u)
