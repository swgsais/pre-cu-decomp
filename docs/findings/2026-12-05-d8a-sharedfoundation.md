# D8a sharedFoundation reconciliation — 2026-12-05

## Scope

`sharedFoundation` is a D3 library that already held 388 reconstructed rows.
The remaining D8a actionable set is **359 rows** (350 `source-matched` + 9
`divergent`) across 31 lineage files under
`engine/shared/library/sharedFoundation/src/`. The largest cluster is the
dynamicVariable type system (DynamicVariable.cpp 80, DynamicVariableList.cpp 43,
DynamicVariableListNestedList.cpp 30, DynamicVariableListNestedList.h 28 = 181).

## Method

Same workflow as sharedNetworkMessages: seed the 22 absent unit sources into
`src/` (9 were already present from D3), split the 359 rows into 15 file-grouped
batches (≤28 fns), dispatch `general` subagents (read-only) to compare each
decompiled target against the lineage body with the standard quirk / TAG /
drift guidance, then promote every MATCH row.

## Result

| verdict | count | disposition |
|---|---|---|
| MATCH | 311 | promoted → `reconstructed` |
| DIVERGENT | 42 | left as-is |
| UNVERIFIABLE | 6 | left as-is |
| **total** | **359** | |

Note: two agents' summary counts differed from their own explicit verdict lists
(sf06 "21/7" vs list 20 D/8 M; sf12 "17/4" vs list 18 M/4 D). The explicit
per-function lists were treated as authoritative.

## Divergences (left un-promoted)

### DynamicVariable value-cache subsystem absent from the target (21 fns)

The lineage (identical in working **and** pristine) implements lazy caching in
every `DynamicVariable::get()` overload (`if (m_cachedValueDirty) { allocate;
parse; dirty=false; } value = *m_cachedValue[0];`) and every ctor initializes
`m_cachedValueDirty(true)` + `m_cachedValue[0/1]=NULL`. In the target **every**
getter converts and writes directly to the output reference — no dirty-flag
branch, no cache alloc, no cache read-back. The 4 ctors never touch the cache
members. Type-guard constants and parse buffers/delimiters all match, so the
divergence is specifically the missing caching. **Not drift** (pristine also has
the caching) — the target was built from a pre-caching revision.

- ctors: `0x0140CF70 / 0x0140D000 / 0x0140D090 / 0x0140D120`
- getters: `0x0140D1B0 / 0x0140D250 / 0x0140D3C0 / 0x0140D470 / 0x0140D7D0 /
  0x0140D8E0 / 0x0140DAF0 / 0x0140DBC0 / 0x0140DDE0 / 0x0140E0D0 / 0x0140E5B0 /
  0x0140E700 / 0x0140E940 / 0x0140EA50 / 0x0140EC80 / 0x0140ED30`
- `0x014117E0` Archive::get(ReadIterator&, DynamicVariable&) missing the
  cache-release block + `m_cachedValueDirty=true` write.
- (The 8 MATCH fns in this file — `get(Unicode::String&)` and the 7
  `getUTF8Length` overloads — have no caching in source, so they match.)

### Reborn drift — working lineage carries features the target lacks

These match the **pristine** upstream, not the working lineage. The working
lineage was modified; the target was not. Reverting the working lineage to
pristine for these would make them match (user decision, same class as
sharedInputMap / OsNewDel.cpp / SseMath.cpp).

- **CrashReportInformation** (5 fns): `0x00AA5200 / 0x00AA5270 / 0x00AA53D0 /
  0x00AA54D0 / 0x00AA5570`. Working lineage carries a reborn "THREADING
  (2026-07-03 zone-in corruption fix)" rewrite (fixed-capacity arrays + writer
  Mutex + full-table marker + index<0 guard). Target matches pristine's
  std::vector implementation exactly. (`install` is byte-identical in both →
  MATCH.) This corroborates the sharedObject AlterScheduler finding that the
  target predates CrashReportInformation.
- **Fatal::formatMessage** `0x00AA1E70`: working lineage widened callStack to
  `uint64`/`%016llX`; target matches pristine `uint32[68]`/`unknown(0x%08X)`
  (272-byte memset of 68 dword stores confirms).
- **RegistryKey::install** `0x00AA74A0`: target does
  `productMachineKey = localMachineKey->createSubkey(path, AF_READ)` (= pristine);
  working lineage replaced this with `RegOpenKeyEx(HKLM,...)` + per-user fallback.
- **SetupSharedFoundation** `0x00A9F640 (MyUnhandledExceptionFilter) /
  0x00A9F970 (install)`: working lineage carries reborn crash-dump work
  (`logs\crash`/`logs\ext` CreateDirectoryA, CaptureStackBackTrace/SymInitialize
  stack-trace, `%p`/ip format); target matches pristine (0 reborn markers).
  `MyUnhandledExceptionFilter` also lacks the `.log`/flushAllTailFileLogObservers
  tail present in *both* sources — an extra divergence beyond drift.

### Genuine (non-drift) target-vs-lineage divergences

- **Crc::calculate** `0x00AA47D0`: binary is a clean **2-parameter**
  `calculate(byte*, int)` hardcoding `init=0xFFFFFFFF`; source (and pristine)
  define a **3-parameter** `calculate(const void*, int, uint32 initCrc=crcInit)`.
  Callers invoke it with 2 args, so the binary ABI really is 2-param. Not drift.
- **Fatal::InternalWarning** `0x00AA20F0`: both lineages declare
  `(format, int extraFlags, va_list, int stackDepth=...)` with an
  `s_warningCallback` block; the target instead has `(format, va_list)`,
  computes stackDepth internally, hardcodes flags=7. Raw-byte decoded. Not drift.
- **Timer::getExpirationOvershoot** `0x0054E2A0`: decompiled body is a
  binary-search-tree/map traversal, unrelated to the lineage's
  `return time - expireTime;`. Likely misattributed VA or a replaced function.
- **DynamicVariable::pack(std::string)** `0x01410860`: binary calls
  `Unicode::narrowToWide` (byte-wise widen); source and pristine both call
  `Unicode::utf8ToWide` (distinct UTF-8 decode fn). Equivalent for ASCII,
  different for non-ASCII. Not drift.
- **ConfigSharedFoundation** (4 fns): `0x00AA7740 (install)` never reads
  `useMemoryBlockManager`/`developmentMode` (23 getKey* calls vs 26 keys) and
  copies frameRateLimit directly; `0x00AA7A70 / 0x00AA7A80 / 0x00AA7A90`
  (getFatal/Warning/LookUpCallStack*) return the stored member unconditionally
  instead of guarding with `getDevelopmentMode()` (32/12/true). Target has no
  developmentMode feature at all. Not drift (pristine has all 26 keys).
- **PerThreadData** (3 fns): `0x00AA4440 / 0x00AA44E0 / 0x00AA4650`. Target's
  PerThreadData predates the lineage's thread-watch feature — `Data` is 0x10
  bytes (no watchHandle), `threadInstall` has no isNewThread param and lacks the
  `_watchThreads()`/DuplicateHandle block, `_removeFromList` nulls the vector
  entry instead of erasing. PerThreadData.cpp is identical in working and
  pristine, so genuine target-vs-lineage divergence.
- **RegistryKey::createSubkey** `0x00AA7150`: target lacks the 2021 "Aconite"
  `ERROR_ACCESS_DENIED` MessageBox UAC fix present in **both** lineage trees.

## UNVERIFIABLE (left un-promoted)

- **NetworkIdArchive int64 thunks** `0x00AA57B0 / 0x00AA57D0 / 0x00AA57F0 /
  0x00AA5810`: these are `Archive::get/put(param, 8)` inline int64/uint64
  archive overloads. Their bodies are correct, but the batch's lineage
  (NetworkIdArchive.cpp:12/31/39) points to a **comment** and **call-sites**;
  the real definitions live in
  `external/ours/library/archive/include/public/archive/Archive.h`. Against
  Archive.h all four would be MATCH — the registry lineage mapping is wrong,
  not the functions. Left un-promoted; flagged for a lineage-mapping fix.
- **DynamicVariableList::addToPackage** `0x01408D50`: source has 3 addVariable
  calls; decompilation shows only 2 virtual calls with lost stream params. Too
  mangled to map confidently.
- **SetupSharedFoundation::remove** `0x00A9FB60`: decompiler shows
  `ExitChain::run()` + a return-value check on `quit()` instead of the source's
  `quit()` + `!getDemoMode()` guard; `quit()` is a known prior Ghidra misparse,
  so the guard could not be resolved. Needs a disassembly-level look.

## Verification

- `symbols.py check`: **161123 rows, 0 errors.**
- `recomp_plan.py` regen: sharedFoundation unit `reconstructed` 366 → **677**
  (+311). All 46 sharedFoundation units now hold reconstructed functions, so
  every one reverts to its historical **D3** milestone — **zero D8a
  sharedFoundation units remain** (no all-divergent unit; each file with
  divergences also holds MATCH fns). The 48 skipped rows (42 DIVERGENT + 6
  UNVERIFIABLE) live inside otherwise-reconstructed units.
  (Registry shows 699 reconstructed sharedFoundation-*lineage* rows; 22 of
  those are MemoryBlockManager macro instantiations whose functions belong to
  clientSkeletalAnimation units — pre-existing, correctly assigned elsewhere.)
- All 311 promoted rows' unit files verified present in `src/` (0 missing).
- Registry diff: 311 rows changed in place; the 48 un-promoted rows untouched.
- Seeding fix: `DynamicVariableLocationData.h` carried a relative include
  (`../../../../../../engine/.../NetworkId.h`) that resolves to a nonexistent
  `engine/engine/...` path **even in the lineage** (the file sits one level
  deeper than the `../`-depth assumes). Changed to the clean
  `#include "sharedFoundation/NetworkId.h"` used by sibling NetworkId.cpp /
  NetworkIdArchive.cpp. The other 21 seeded files have clean includes.