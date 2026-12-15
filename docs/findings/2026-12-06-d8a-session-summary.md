# D8a Shared-Lib Reconciliation Session Summary (2026-12-06, session 2)

Continuation of the D8a shared-library reconciliation from
`docs/HANDOFF-d8a-2026-12-06.md` (commit b1497bf, which recorded 7 areas /
1372 fns done in the prior session). This session completed **every
remaining reconcilable D8a area**.

## Work Completed

- **11 commits** pushed to origin/main (8380102..313b0bb).
- **1211 functions** promoted to `reconstructed`
  (evidence `reconstructed:2026-12-06;reconciled:subagent-body-review`).
- **23 areas** touched (10 large/mid + 13 small).
- All work verified: `symbols.py check` = **161123 rows, 0 errors** after
  every commit; `recomp_plan.py` regenerated after every area.

| area | promoted | commit | findings doc |
|---|---|---|---|
| sharedGame | 593 | 8380102 | 2026-12-06-d8a-sharedgame.md |
| sharedCollision | 153 | f7f623b | 2026-12-06-d8a-sharedcollision.md |
| sharedUtility | 104 | 36442eb | 2026-12-06-d8a-sharedutility.md |
| archive | 59 | 7cc81bd | 2026-12-06-d8a-archive.md |
| sharedDebug | 48 | 31394aa | 2026-12-06-d8a-shareddebug.md |
| sharedFractal | 42 | 28c4cee | 2026-12-06-d8a-sharedfractal.md |
| unicode | 39 | da58fd9 | 2026-12-06-d8a-unicode.md |
| sharedMath | 38 | 93f9be2 | 2026-12-06-d8a-sharedmath.md |
| sharedXml | 29 | b462dba | 2026-12-06-d8a-sharedxml.md |
| localization | 27 | 47f42fb | 2026-12-06-d8a-localization.md |
| 13 small areas | 79 | 313b0bb | 2026-12-06-d8a-small-areas.md |

The 13 small areas: sharedNetworkMessages (4), swgSharedUtility (13),
sharedNetwork (13), sharedSynchronization (12), sharedCommandParser (7),
sharedLog (5), sharedRemoteDebugServer (5), sharedCompression (5),
sharedPathfinding (4), sharedRandom (4), sharedSkillSystem (3),
localizationArchive (2), sharedRegex (2).

## Method

The proven D8a workflow (HANDOFF §1) was used throughout: survey the true
registry state (never trust units.csv "named" counts) → seed absent files
raw from the working lineage (never overwrite tracked files) → batch ≤20-28
fns → dispatch `general` subagents (≤8 concurrent) for body-review of
`<decomp-vault>/decompiled/<4hex>/<va>.c` against
`<rig>/repo/src/<lineage-path>` → verdicts
MATCH/DIVERGENT/UNVERIFIABLE → promote MATCH → verify unit files → regen
plan → check → findings doc → commit → push via `qdecomp-sync push`.

Subagent step-exhaustion happened 3× (sharedGame batches 22 & 31,
sharedNetworkMessages batch 0); each was re-dispatched (whole or split into
halves) with an explicit "complete verdict list mandatory" note. All worklist
VAs were covered exactly once per area (verified by the coverage check in
`/tmp/build_verdicts.py`).

## Divergence taxonomy (this session)

- **Version skew (target older than BOTH lineages)** — the dominant category.
  The target binary (SwgClient_r-0.0.119.798) was built from source revisions
  predating the pinned lineage. Examples: Command class older revision
  (sharedGame), UCMP compact 3-byte (AssetCustomizationManager), MatchMaking*
  class-layout skew, ShipChassisSlotType enum −3, WearableEntry older
  4-member class, PlayerQuestData lacks m_hasReceivedReward, States.cpp 34
  vs 41 entries (swgSharedUtility), MapLocation lacks m_size
  (sharedNetworkMessages), XmlTreeDocument lacks m_track (sharedXml),
  SuiPageData lacks m_associatedLocation, TravelManager lacks name→index map.
  Left `named`/`source-matched`/`divergent`, documented per area.
- **Reborn drift (working lineage ≠ pristine; target == pristine)** —
  TextManager getAppropriateWord/checkText (sharedDebug-adjacent, sharedGame),
  UTF8ToUnicode (unicode), ~TableAllocator (sharedUtility), CallStackCollector
  ×9 (sharedDebug — working lineage is a PARTIAL reconstruction; pristine has
  all 9, target matches pristine). Left un-promoted; reverting/completing the
  lineage to pristine would fix (user decision).
- **Registry misattribution (bodies correct, names wrong)** — do NOT promote;
  recorded for a separate registry-fix pass:
  - 0x011FB0E0 (sharedGame): body is rbtree lower_bound helper, not
    AttachmentKey ctor.
  - 0x0120B120 (sharedGame): body is getProfessionInfo, not getEqVector.
  - 0x005313B0 (sharedGame): body is out-param copy, not Nebula::getAmbientSound.
  - 0x00501660 (localization): body is out=this->[0] (ret $4), not
    LocalizedString::getNumLines.
  - 0x0129D8E0 (sharedCollision): body is MultiListHandle ctor, not
    BaseClass ctor.
- **UNVERIFIABLE leftovers worth revisiting** — PositionVertexIndexer ×5
  (sharedMath): decompiled bodies use rb-tree/vector-value containers vs both
  sources' hash_multimap/int; VA mapping or lineage reconstruction unreliable,
  needs re-check. SpatialChat get 0x00B1BA00 (sharedNetworkMessages): too
  mangled.

## Remaining D8a state (verified dead end for reconciliation)

After this session, **0 actionable rows remain in the 22 D8a unit queue** that
are reconcilable. Everything left is one of:

1. **BLOCKED — needs user decision** (do not touch):
   - sharedInputMap (87 named): working lineage carries an intentional reborn
     multi-joystick feature absent from the target. Revert lineage to pristine
     (MAX_JOYSTICKS=1) then reconcile, OR keep the feature and skip.
   - sharedMemoryManager / OsNewDel.cpp (12 named): working lineage modernized
     the naked-asm operator new/delete stubs; target matches pristine.
   - sharedMath / SseMath.cpp (5 named): working lineage carries rewritten
     intrinsics; target matches pristine.
2. **Divergent leftovers** (genuine target-vs-source differences; the lineage
   source cannot reproduce them): sharedGame 102, sharedNetworkMessages 15,
   sharedMath 15 (incl. SseMath+PVI), sharedObject 39, sharedFile 6,
   sharedUtility 4, swgSharedUtility 3.
3. **Binary-only** (empty lineage, not reconcilable): ~4809 rows, incl.
   BadgesResponseMessage.cpp (4), ui/UIWatcher (2), and the bulk of
   sharedGame/sharedNetworkMessages/sharedObject/sharedMath/sharedFile/
   sharedUtility/swgSharedUtility named rows.

## Separate observation (NOT D8a reconciliation)

**5990 registry rows have lineage but `unit=''` (unassigned)** — including all
87 sharedInputMap rows, all 39 sharedObject rows, and 3 D4-milestone
swgSharedNetworkMessages rows. The `assign_units` cascade has not assigned
them to units. This is a unit-assignment / data-hygiene task, distinct from
D8a body-review reconciliation, and does not make any of them reconcilable
(they are still blocked/divergent/binary-only). Flagged for whoever owns the
plan cascade.

## Rig facts (unchanged)

- Python: `<decomp-vault>/venv/bin/python`. Vault read-only.
- Lineage (working): `<lineage-src>` (read-only).
- Pristine: `<lineage-upstream-src>` (read-only).
- `recomp_plan.py` takes ~4-5 min CPU — always run in background.
- Push only via `qdecomp-sync push`. Never force-push. Never edit
  `<repo>`.
- Subagent batches: ≤20-28 fns (≤16 complex). Batches >40 die silently.
- Helper scripts in /tmp: survey.py, seed_area.py, make_batches.py,
  build_verdicts.py (with coverage check), promote via skill scripts.