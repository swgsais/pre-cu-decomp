# D8a swgSharedNetworkMessages reconciliation — 2026-12-05

## Scope

`swgSharedNetworkMessages` lives under the **`game/`** tree (not `engine/`):
lineage prefix `game/shared/library/swgSharedNetworkMessages/`. The D8a
actionable set is **54 `named` rows with lineage** across 4 files:
SetupSwgSharedNetworkMessages.cpp (47, the D8a core unit) plus 7 rows in the
D4 survey units (ResourceListForSurveyMessage.cpp/.h, SurveyMessage.cpp).
SetupSwgSharedNetworkMessages.cpp was seeded into `src/`; the survey files were
already tracked.

**BadgesResponseMessage.cpp** is a separate D8a unit whose 4 `named` rows
(ctor ×2, dtor, deleting_destructor) carry **empty lineage** — the file does not
exist in the lineage tree, so it is a binary-only unit. It is not
lineage-reconcilable and remains D8a (would need target-only analysis).

## Method

Split the 54 rows into 3 file-grouped batches (≤24 fns), dispatch `general`
subagents (read-only) with the standard quirk / TAG / drift guidance, then
promote every MATCH row.

## Result

| verdict | count | disposition |
|---|---|---|
| MATCH | 51 | promoted → `reconstructed` |
| DIVERGENT | 3 | left as-is (`named`) |
| UNVERIFIABLE | 0 | — |
| **total** | **54** | |

## Divergences (left un-promoted) — version skew, not drift

Pristine and working lineage are byte-identical for SetupSwgSharedNetworkMessages.cpp
(`diff` = NO_DIFF), so the target matches neither — not reborn drift.

- `0x011962B0` packCharacterMatchResultVectorMessage and `0x01196340`
  unpackCharacterMatchResultVectorMessage: the target casts to
  `MessageQueueGenericValueType<std::vector<MatchMakingCharacterResult>>` (RTTI
  name + vftable confirm) and packs a count-prefixed vector with 0x50-byte
  elements; the lineage (lines 311/320) casts to
  `MessageQueueGenericValueType<MatchMakingCharacterResult>` and packs a single
  40-byte struct. Different RTTI target, serialization, and element size.
- `0x01197250` SetupSwgSharedNetworkMessages::install: 50 registrations vs 54 in
  lineage. Extra `CM_setVisible` (0x155) and `CM_commandQueueAdd` (0x167);
  missing `CM_commandTimer`, `CM_requestActivateQuest`, `CM_requestCompleteQuest`,
  `CM_staticLootItemData`, `CM_showLootBox`, `CM_forceActivateQuest`. The
  group/lottery block (0x436–0x43f) is shifted −1 vs the lineage CM enum, so the
  target was built against a different `GameControllerMessage.def`.

## Notes

- **Lineage gap:** `MentalStates.def` / `Behaviors.def` are missing from the
  working lineage tree but present in pristine. Does not affect the reviewed
  functions (their enum values were verified against the .def files / headers).
- All other Setup functions are standard `dynamic_cast`/`safe_cast` → null-check
  → inlined `Archive::put`/`get` pack/unpack template instantiations; RTTI type
  names match lineage template args after resolving typedefs (uint32 =
  `unsigned long` on Win32, NetworkId value at +8 with 4-byte alignment pad).

## Verification

- `symbols.py check`: **161123 rows, 0 errors.**
- `recomp_plan.py` regen: swgSharedNetworkMessages reconstructed 45 → **96**
  (+51, registry lineage basis). SetupSwgSharedNetworkMessages.cpp now 44/47
  recon (3 divergent left) and reverts to **D4**. **BadgesResponseMessage.cpp is
  the sole remaining D8a swgSharedNetworkMessages unit** — binary-only, no
  lineage, not reconcilable by this workflow.
- All 51 promoted rows' unit files verified present in `src/` (0 missing).
- Registry diff: 51 rows changed in place; the 3 un-promoted rows untouched.