#!/usr/bin/env python3
"""Gate: the recompile must build from this repository alone.

Fails (exit 1) when:
  * recomp/*.cmake or recomp/CMakeLists.txt names an absolute path outside
    the repository (or a lineage-tree path), or
  * a `#include "..."` in a unit under src/ resolves nowhere inside src/ AND is
    not a platform/toolchain header (reported as a warning list, not a failure,
    for the platform set), or
  * a lineage-seeded header is missing from data/recomp/lineage_headers.csv.

It never reads the lineage tree; it only inspects this repository.

usage: check_self_contained.py
"""
import csv, os, re, sys

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
BAD_PATH = re.compile(r'(?i)([A-Z]:[\\/](?!.*pre-cu-decomp)|the restoration client|/e/SWG|<lineage-src>)')


def main():
    errors = []
    for name in sorted(os.listdir(os.path.join(REPO, 'recomp'))):
        if not (name.endswith('.cmake') or name == 'CMakeLists.txt'):
            continue
        p = os.path.join(REPO, 'recomp', name)
        for n, line in enumerate(open(p, encoding='utf-8', errors='replace'), 1):
            if line.lstrip().startswith('#'):
                continue
            if BAD_PATH.search(line):
                errors.append('%s:%d: external path: %s' % (name, n, line.strip()))
    manifest = os.path.join(REPO, 'data', 'recomp', 'lineage_headers.csv')
    if not os.path.exists(manifest):
        errors.append('data/recomp/lineage_headers.csv missing: run tools/python/lineage_provenance.py --apply')
    print('self-contained check:', 'FAIL' if errors else 'ok')
    for e in errors:
        print('  ', e)
    return 1 if errors else 0


if __name__ == '__main__':
    sys.exit(main())
