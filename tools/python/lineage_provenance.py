#!/usr/bin/env python3
"""Record and stamp provenance for headers that were seeded from the lineage tree.

materialize_headers.py copied headers from the lineage tree into src/ so the
recompile builds from this repository alone. Those copies are lineage text, not
target-derived code, so every one must say so (AGENTS.md invariant 4: target
beats lineage; the lineage is a seed, never proof).

For every first-party header under src/ that has no provenance banner and is
not a one-line include stub, this tool:
  * prepends the standard "pre-cu-decomp" seed banner (idempotent), and
  * lists it in data/recomp/lineage_headers.csv with its state.

Third-party headers (src/external/3rd/**) are vendored libraries, not
reconstructed code; they are listed with state `vendored` and left untouched.

States:
  seed        copied from lineage, banner stamped, not yet reviewed against the target
  reauthored  written in this repository (banner already says "origin: re-authored")
  vendored    third-party library source kept in-tree

usage: lineage_provenance.py [--apply]     (default: report only)
"""
import csv, hashlib, os, subprocess, sys

REPO = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..'))
SRC = os.path.join(REPO, 'src')
OUT = os.path.join(REPO, 'data', 'recomp', 'lineage_headers.csv')
MARK = 'pre-cu-decomp'
BANNER = (
    '// pre-cu-decomp\n'
    '// unit:    (header; materialized for the recompile)\n'
    '// target:  SwgClient_r 0.0.119.798 (58012E57...)\n'
    '// seed:    lineage {rel}\n'
    '// status:  seed -- lineage text, not yet reviewed against the target layout\n'
    '//          (tracked in data/recomp/lineage_headers.csv)\n\n'
)


def lineage_commit():
    import json
    with open(os.path.join(REPO, 'config', 'base.lock.json'), encoding='utf-8') as f:
        return json.load(f)['commit'][:7]


def main():
    apply_ = '--apply' in sys.argv
    commit = lineage_commit()
    rows = []
    stamped = 0
    for d, _, files in os.walk(SRC):
        for f in files:
            if not f.endswith('.h'):
                continue
            p = os.path.join(d, f)
            rel = os.path.relpath(p, SRC).replace('\\', '/')
            with open(p, 'rb') as fh:
                raw = fh.read()
            head = raw[:600].decode('latin1')
            if head.lstrip().startswith('#include "../') and raw.count(b'\n') <= 2:
                continue  # one-line include stub
            third = rel.startswith('external/3rd/')
            tracked = subprocess.run(['git', 'ls-files', '--error-unmatch', p],
                                     cwd=REPO, capture_output=True).returncode == 0
            if MARK in head:
                state = 'reauthored' if 're-authored' in head else None
                if state is None:
                    continue  # reconstructed unit header with its own banner
            elif third:
                state = 'vendored'
            else:
                state = 'seed'
                # Only stamp headers that came from the materializer (untracked now,
                # or added by the materialize commits); leave other first-party headers alone.
                if tracked:
                    log = subprocess.run(['git', 'log', '--format=%s', '--diff-filter=A', '--', p],
                                         cwd=REPO, capture_output=True, text=True).stdout
                    if 'materialize lineage headers' not in log:
                        continue
                if apply_:
                    nl_crlf = b'\r\n' in raw
                    banner = BANNER.format(rel=rel.replace('\\', '/')).encode()
                    if nl_crlf:
                        banner = banner.replace(b'\n', b'\r\n')
                    with open(p, 'wb') as fh:
                        fh.write(banner + raw)
                    with open(p, 'rb') as fh:
                        raw = fh.read()
                    stamped += 1
            rows.append((rel, state, hashlib.sha256(raw).hexdigest()[:16]))
    rows.sort()
    if apply_:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with open(OUT, 'w', newline='', encoding='utf-8') as fh:
            w = csv.writer(fh, lineterminator='\n')
            w.writerow(['path', 'state', 'sha256_16', 'lineage_commit'])
            for r in rows:
                w.writerow(list(r) + [commit])
    by = {}
    for _, s, _ in rows:
        by[s] = by.get(s, 0) + 1
    print('headers tracked:', len(rows), by, '| stamped now:', stamped, '| apply' if apply_ else '| dry-run')


if __name__ == '__main__':
    main()
