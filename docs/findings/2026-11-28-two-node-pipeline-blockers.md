# 2026-11-28 two-node region pipeline: blockers found and fixed

The region review pipeline (`qdecomp-review` → opencode workers on the two
local Qwen instances) silently stalled, then produced results at ~0.3–0.45
min/target once three independent blockers were fixed. Each was verified
end-to-end before the full run was trusted.

## Blockers

1. **Write-locked home dir killed every worker in ~1 s.**
   The runner's shell cannot create files under `<home>` (sandbox
   allow-list: `<rig>/...` and `/tmp` only), but opencode
   needs a writable `XDG_DATA_HOME` for its log/db at startup. Every
   `opencode run` died with `PermissionDenied: FileSystem.open
   (…/opencode.log)` before the model ran. Fix: `qdecomp-review` sets
   `XDG_DATA_HOME=/tmp/qdecomp-xdg-<node>` per node (own dir per node so the
   two workers never race on one db).

2. **opencode matches permission rules against normalized (cwd-relative)
   paths.**
   The agent config's allow rule `*qwen-agent/review/*` was denied for the
   worker's own output file. opencode's log (`opencode.log`,
   `evaluated permission=edit pattern=…`) showed why: a model-supplied
   absolute path `<rig>/review/072/region-072.tsv` is
   evaluated as `../review/072/region-072.tsv` (relative to the driver's
   cwd, a sibling of `review/`), which does not contain the literal
   substring `qwen-agent/review/`. Fix: add `*review/*` to the agent's edit
   allow rules — matches the absolute form (`data/work/qwen-agent/review/…`),
   the sibling form (`../review/…`) and the plain form (`review/…`) alike.
   Verified: region 072, the region that had failed, now completes.

3. **Checker false-positived template names with `::` inside the args.**
   `_STL::__equal_range<…, NameInfo::LessNameComparator, int>` — the old
   leaf extraction (`name.split("::")[-1]`) yielded
   `NameInfo::LessNameComparator,int>`, which no source line contains. Fix:
   strip the trailing *balanced* `<…>` before taking the last `::` segment.
   (A first fix reused the row-number variable and broke the
   `row N` reporting; variable renamed.)

## Optimizations

- **Staged digests** (`tools/python/region_stage.py`) precompute body,
  callers, callees per target so workers do lookups, not pipeline work.
  Extended with `strings` (the literals the function references — assert /
  warning text usually contains the function's own name, the strongest
  anchor) and `neighbour_lineages` (established lineage file:line within
  0x300 — one translation unit per file, so usually the source file of the
  run).
- **Driver self-repair**: on format problems it re-invokes the worker with
  the exact problem list and the existing file to fix (resume-from-partial
  also means a crashed/errored worker loses only unflushed work).

## Throughput

Regions 092/072/086 (34–46 targets) completed in 11–16 min each
(~0.3 min/target/node). Remaining ~6,100 targets over 49 regions ≈ a
day-plus two-node run; the digest optimizations should shorten it.
