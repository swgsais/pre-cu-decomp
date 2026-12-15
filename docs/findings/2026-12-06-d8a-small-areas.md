# D8a small-areas reconciliation — 2026-12-06 (13 areas, one pass)

After the six large areas (sharedGame, unicode, sharedFractal, sharedCollision,
sharedXml, localization) and the four mid areas (sharedUtility, archive,
sharedDebug, sharedMath), the remaining 13 small D8a areas were reconciled in
a single pass: 1 subagent batch per area, 79 fns promoted, 19 left un-promoted.

`symbols.py check` → **161123 rows, 0 errors** after the combined regen.

| area | worklist | promoted | divergent/unverifiable |
|---|---|---|---|
| sharedNetworkMessages (leftovers) | 19 | 4 | 14 D + 1 U |
| swgSharedUtility | 16 | 13 | 3 D |
| sharedNetwork | 14 | 13 | 1 D |
| sharedSynchronization | 12 | 12 | — |
| sharedCommandParser | 7 | 7 | — |
| sharedLog | 6 | 5 | 1 D |
| sharedRemoteDebugServer | 5 | 5 | — |
| sharedCompression | 5 | 5 | — |
| sharedPathfinding | 4 | 4 | — |
| sharedRandom | 4 | 4 | — |
| sharedSkillSystem | 3 | 3 | — |
| localizationArchive | 2 | 2 | — |
| sharedRegex | 2 | 2 | — |
| **total** | **99** | **79** | **20** |

## Divergences by area

### sharedNetworkMessages leftovers (14 D + 1 U) — older source snapshot

The binary's sharedNetworkMessages was built from an older snapshot:

- **MapLocation (4)**: 0x00ACF050, 0x00ACEED0, 0x00ACEF50 (ctors),
  0x00ACF150 (operator=) — binary class has NO `m_size` member; BOTH pristine
  and working lineage have it. Not drift.
- **CmdStartScene dtor 0x00ACA000 + LoginClientId dtor 0x00ACA5E0** —
  vtable-store anomaly + missing member destructions.
- **PlayClientEffect destructors (3)**: 0x00522B60, 0x00522C50, 0x00522D20 —
  each destroys one fewer AutoVariable member than declared.
- **SetupSharedNetworkMessages::install 0x00AC8780** — binary installs ~15
  fewer message classes than lineage, has MessageQueueWeaponRanges (not in
  lineage), plus ExitChain::add.
- **Archive chunk sequences (4)**: CombatSpam put 0x00B1B970, ShowFlyText
  get/put 0x00B1DE60/0x00B1E0A0, SpatialChat put 0x00B1BC40 — truncated /
  reordered vs lineage.
- **SpatialChat get 0x00B1BA00** — UNVERIFIABLE (too mangled).

MATCH: registerControllerMessageHandler 0x00B0CFC0, allowFromClient
0x00B0D200, CombatSpam get 0x00B1B720, MissionListResponseData
deleting_destructor 0x00B16130.

### swgSharedUtility (3 D) — States.cpp count

0x012DE1B0 (install), 0x012DE370 (getStateName), 0x012DE3A0
(getStateStringId): target `cs_stateNames` table has **34** entries; BOTH
sources have **41** (extra 7: performingDeathBlow, disguised, electricBurned,
coldBurned, acidBurned, energyBurned, kineticBurned). Verified three ways
(asm `cmp $0x22`, bound 0x22, install loop end = start + 34×28). Pristine also
41 → not drift; target predates the 7 newer states. Attributes/Locomotions/
Postures/SpeciesRestrictions all match (install loops 9/22/15 verified by
iteration counts; isEligible jump-table decoded from raw disasm — decompiled
expression was an artifact).

### sharedNetwork (1 D)

0x012B3630 `Services::Services` — target contains an extra
`DebugFlags::registerFlag(s_logBackloggedPackets, "SharedNetwork",
"logBackloggedPackets")` call; source ctor (lineage + pristine) is only
`UdpLibraryMT::getMutex()`. That registerFlag belongs to
NetworkHandler::install() in both trees. Not a merge with install() (its
other calls absent). Caveat: decompiler function-boundary artifact not fully
ruled out from C alone.

### sharedLog (1 D)

0x012CAD30 `SetupSharedLog::install` — missing the
`TailFileLogObserver::install()` call (line 71) present in BOTH sources
(non-trivial: `registerObserverType("tailfile", create)`, cannot be optimized
away). Target predates TailFileLogObserver. (Note: the working-lineage repo
is missing TailFileLogObserver.cpp itself, but both SetupSharedLog.cpp copies
reference the call.)

## Clean sweeps (no divergences)

- **sharedSynchronization (12)**: Gate/Mutex/RecursiveMutex/Semaphore wrap
  the expected kernel32 calls exactly (CreateEventA, InitializeCriticalSection,
  CreateSemaphoreA, WaitForSingleObject INFINITE, ReleaseSemaphore).
- **sharedCommandParser (7)**: CommandParserHistory — deque layout
  (m_index@0, m_history@4, m_maxSize@8=50), back/forward/push dedup/trim,
  getHistoryCommandByAbbrev — all match.
- **sharedRemoteDebugServer (5)**: install/remove/open/close/send — port
  0x115C=4444 verified; ConnectionAllocator template from Service.h.
- **sharedCompression (5)**: ZlibCompressor pool logic (threshold 0x10000,
  mutex + pop-back pool, range-check free) — all match.
- **sharedPathfinding (4)**: SetupSharedPathfinding install/remove +
  findNeighbor/expandBuildingGraph — all enum constants verified (PNT_*,
  PGT_Building=1).
- **sharedRandom (4)**: ConfigSharedRandom KEY_BOOL; RandomGenerator Schrage
  (IA=0x41a7, IM=0x7fffffff, IQ=0x1f31d, NTAB=322; compiler's
  `IA*idnum - IM*(idnum/IQ)` algebraically identical since IA·IQ+IR=IM);
  SetupSharedRandom install.
- **sharedSkillSystem (3)**: ensureProperSkillName (a-z0-9_- charset,
  reserve(38)); SkillObjectArchive get/put (0xffff length escape).
- **localizationArchive (2)**: StringIdArchive get (3 reads + setters,
  setTextIndex(0)) / put (table/textIndex/text order).
- **sharedRegex (2)**: ConfigSharedRegex KEY_BOOL; SetupSharedRegex install
  (pcre_malloc/pcre_free hooks, ExitChain).

## Verification

- 99/99 worklist VAs covered exactly once across 13 batches.
- 79 promoted, 0 missing unit files.
- `recomp_plan.py` regenerated; `symbols.py check` → 161123 rows, 0 errors.