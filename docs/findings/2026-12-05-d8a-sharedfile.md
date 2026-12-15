# D8a sharedFile reconciliation — 2026-12-05

## Scope

`sharedFile` already held 185 reconstructed rows. The remaining D8a actionable
set is **73 rows** (70 `source-matched` + 3 `divergent`) across 10 lineage files
under `engine/shared/library/sharedFile/src/` (FileStreamer, FileStreamerThread,
AsynchronousLoader, OsFile, FileNameUtils, IndentedFileWriter, ConfigSharedFile,
Iff, TreeFile, SetupSharedFile). 8 files were seeded into `src/`; Iff.cpp and
TreeFile.cpp were already tracked.

## Method

Split the 73 rows into 3 file-grouped batches (≤25 fns), dispatch `general`
subagents (read-only) with the standard quirk / TAG / drift guidance, then
promote every MATCH row.

## Result

| verdict | count | disposition |
|---|---|---|
| MATCH | 67 | promoted → `reconstructed` |
| DIVERGENT | 6 | left as-is |
| UNVERIFIABLE | 0 | — |
| **total** | **73** | |

## Divergences (left un-promoted)

### Reborn drift — working lineage ahead of the target (3 fns)

The working lineage has drifted ahead of the target binary in two files; the
target was compiled from pristine-equivalent source. These match **pristine**,
not the working lineage. Reverting the working lineage to pristine would make
them match (user decision, same class as sharedInputMap / OsNewDel.cpp /
SseMath.cpp).

- **AsynchronousLoader.cpp** — working lineage added an `ms_drainAllCallbacks`
  feature (pristine lacks it, diff-confirmed):
  - `0x00A962A0` remove — lineage sets `ms_drainAllCallbacks` around the drain
    loop; target has no such stores.
  - `0x00A96BA0` processCallbacks — lineage uses `ms_drainAllCallbacks ? 0 : ...`
    + `timeBudgetMs`/`Clock::timeMs()` budget break; target has neither.
- **ConfigSharedFile.cpp** — working lineage added 3 config keys
  (`asynchronousLoaderCallbackTimeBudgetMs`, `searchPathNegativeCache`,
  `searchPathFileManifest`); `0x00A98B50` install in the target reads only the
  pristine 4 keys.

(FileNameUtils.cpp is byte-identical pristine↔working — no drift there.)

### Genuine target-vs-lineage divergences (3 fns)

In each the feature exists in **both** lineages, so the target matches neither —
not drift. Assembly-confirmed against the raw target binary.

- `0x00A93F00` IffNamespace::isValid — target lacks the `length<=0 -> false`
  entry check (returns true) and the `subLength!=0` guard on TAG_FORM recursion.
- `0x00A93DF0` SetupSharedFile::install — `FileManifest::install()` call absent
  (8 install calls vs lineage's 9+); no FileManifest symbol exists in the target
  registry at all.
- `0x00A9B7D0` OsFile::read — on ReadFile failure goes straight to
  `GetLastError -> Fatal`; the `998`-error WARNING/return-0 "miles crasher hack"
  branch (present in both lineages) is missing.

## Notes

- Two pre-pass `divergent` flags did not survive comparison and were promoted as
  MATCH: `0x00A9AD90` ~File (body is the inlined/thunked close()) and
  `0x00A9C1F0` Request::operator new (standard allocate-only body). `0x00A966C0`
  submitRequest (stale `divergent`) also matched.
- All sharedFile units hold at least one promoted fn, so none remain all-divergent.

## Verification

- `symbols.py check`: **161123 rows, 0 errors.**
- `recomp_plan.py` regen: sharedFile reconstructed 185 → **252** (+67, registry
  lineage basis). 13 of 14 sharedFile units now sit at their historical
  milestone; **SetupSharedFile.cpp remains the sole D8a sharedFile unit** — its
  only fn `0x00A93DF0` install is divergent (missing FileManifest::install).
  The 3 prior `divergent` rows (~File 0x00A9AD90, Request::operator new
  0x00A9C1F0, submitRequest 0x00A966C0) were confirmed MATCH and promoted.
- All 67 promoted rows' unit files verified present in `src/` (0 missing).
- Registry diff: 67 rows changed in place; the 6 un-promoted rows untouched.