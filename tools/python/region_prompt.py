"""Emit the task prompt for one region-review job (region + reviewer).

Usage:
  python tools/python/region_prompt.py 002 [reviewer]   # prints the prompt

The prompt is deliberately small: all bulk data (bodies, callers, anchors,
rules) lives in the staged files under <staged-root>/NNN/, so each reviewer
response stays well under the output-token limit and no data is duplicated
into the transcript.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

REGIONS = Path(os.environ.get("QDECOMP_REGIONS", "<decomp-vault>/work/region"))
STAGED = Path(os.environ.get("QDECOMP_STAGED", "/tmp/qdecomp-staged"))
OUTREPO = Path("<rig>/repo/review-out")
METHOD = "<rig>/repo/docs/methods/region-review.md"


def main(argv):
    if not argv:
        sys.exit(__doc__)
    n = argv[0].zfill(3)
    reviewer = argv[1] if len(argv) > 1 else "the region reviewer"
    tsv = OUTREPO / n / f"region-{n}.tsv"
    stg = STAGED / n
    if not (stg / "digest.tsv").exists():
        sys.exit(f"stage {n} first: python tools/python/region_stage.py {n}")
    print(f"""Review region {n} as {reviewer}.

Work with the staged files (already computed; do NOT re-derive them):
- {stg}/digest.tsv   one row per target: va, size, prev_name, lineage, body, callers, callees
- {stg}/anchors.tsv  established names near the region (attaches to maps/instances)
- {stg}/tasks.txt    output file, column format, verdicts, rules
- {REGIONS}/region-{n}.json   full metadata if the digest is not enough
Method doc (read once, at the start): {METHOD}

Output file: {tsv}   (inside the repo -- the write tool works there; never write outside the repo)
Header line: va<TAB>verdict<TAB>name<TAB>file<TAB>line<TAB>evidence
Every row has EXACTLY six tab-separated fields: empty name/file/line/evidence
are still emitted as empty strings between the tabs (five-column rows fail).

Workflow (strict):
1. Read digest.tsv in one or two reads. Start the output file with its header line.
2. Work through targets in address order in batches of 5-10. For each: read the
   cited source file once (grep the method leaf, record the line); append the
   batch's rows to the output file with the write/edit tool BEFORE the next batch.
3. Budget: at most 6 tool calls per batch. If a target is not nailed within its
   batch, record it as unknown (or no-source-counterpart with empty name for
   obvious STL) and move on. Completeness beats depth; a wrong name is worse
   than no name.
4. When all targets have a row, stop. Report verdict counts + doubtful names only.

Constraints:
- No command substitution or backticks in any bash command.
- No git. No other regions' files. Scratch in /tmp only.
- match-strong: body proves it. match-weak: mostly position. Both need
  file:line where the method leaf is on that line (verified by the checker).
- no-source-counterpart: STL/2005-only code; full STLport template arguments
  when the caller+anchors prove the instantiation, else empty name.
- never read anything under <repo>.
""")


if __name__ == "__main__":
    main(sys.argv[1:])
