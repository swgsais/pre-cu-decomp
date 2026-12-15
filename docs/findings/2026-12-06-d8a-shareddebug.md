# D8a sharedDebug reconciliation — 2026-12-06

## Scope

sharedDebug area: 57 actionable rows across 7 lineage files — DataLint.cpp
18, Profiler.cpp 15, RemoteDebug_inner.cpp 11, CallStackCollector.cpp 9,
DebugFlags.cpp 2, DebugHelp.cpp 1, ProfilerTimer.cpp 1.
PREFIX `engine/shared/library/sharedDebug/`. 2 files seeded raw from the
working lineage; 5 already tracked. 0 unresolved relative includes.

## Method

Proven D8a workflow: 4 subagent batches (9 + 20 + 15 + 13 fns), body-review
of decompiled targets against
`src/engine/shared/library/sharedDebug/src/{shared,win32}/*`. 57/57 VAs
covered exactly once.

## Result

| | count |
|---|---|
| worklist | 57 |
| **promoted (MATCH)** | **48** |
| DIVERGENT (drift) | 9 |

`recomp_plan.py` regenerated; `symbols.py check` → **161123 rows, 0 errors**.

## Divergences (9 rows) — ALL CallStackCollector.cpp, ALL drift

The working lineage's `CallStackCollector.cpp` is a **partial reconstruction**
(107 lines, only `install`/`sample`); its header states the Node/namespace
helpers are "declared in the header and referenced here but not defined in
this unit" / "reconstructed elsewhere" — but grep confirms NO definitions
exist anywhere in the repo. The **pristine** upstream file contains all 9
functions at exactly the batch's referenced lines, and the decompiled target
matches the pristine for all 9 → DIVERGENT "drift" per the rule (target ==
pristine ≠ working lineage).

VAs: 0x00A90250 (compare), 0x00A90270 (Node ctor), 0x00A90300 (Node dtor),
0x00A90480 (getName), 0x00A90490 (addCallStack), 0x00A90600 (Node::
debugReport), 0x00A90AB0 (remove), 0x00A90AD0 (clear), 0x00A90B70
(debugReport).

**Fix**: complete the working lineage's CallStackCollector.cpp from pristine
(a user/lineage decision — same class as sharedInputMap/OsNewDel/SseMath).
Then these 9 become promotable.

Caveats noted by the reviewer: getName (0x00A90480) body is empty (weak
evidence, match-weak); addCallStack (0x00A90490) shows crc/copy size 0x62
vs pristine 0x68 while the allocation is 0x68 (likely decompiler artifact of
inlined memcpy/Crc, unresolved without raw asm); working-lineage header
declares addCallStack(uint64*) vs pristine uint32* — decompiled copies dwords,
so the header's uint64 is likely a reconstruction error.

## Notable confirmations

- DataLint (18): all 12 asset-type checkers (strstr literals resolved
  against the binary with pefile — .stf/.pob/.trn/.dds/.trt/object/ etc.),
  writeError 4096-buf split, getList fprintf, sortByNameLess inlined
  two-byte strcmp (registry correction confirmed), reportPriority compare.
- Profiler (15): production-build artifacts confirmed — leaveWithTime keeps
  the WARNING underflow call but drops DEBUG_FATAL name check;
  generateReport lacks PROFILER_AUTO_BLOCK_DEFINE; ms_enabled/
  ms_desiredEnabled live at 0x018acdc4/0x018acdc5.
- RemoteDebug_inner (11): payload-copy enum sets {0,1,4,5,6,7,0xC} client /
  {0,1,4,5,6} server both consistent with lineage; 0x013E4FF0's large
  cleanup body is RemoteDebug::remove() inlined.
- 0x00A92560: `rdtsc; ret` == __rdtsc() intrinsic (lineage's naked-asm →
  intrinsic rewrite is equivalent).

## Verification

- 57/57 VAs covered; 48 promoted, 0 missing unit files.
- `symbols.py check` → 161123 rows, 0 errors.