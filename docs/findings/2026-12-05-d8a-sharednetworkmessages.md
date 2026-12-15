# D8a sharedNetworkMessages reconciliation — 2026-12-05

## Scope

`sharedNetworkMessages` is the largest remaining D8a tractable area: 60 plan units,
489 rows assigned in `data/recomp/units.csv`. Of those, 206 are CRT static-init
thunks (`pc_sharednetworkmessages_static_*`, evidence `crt-init-table;...;static-init`)
— synthesized, non-actionable, no lineage. The actionable set is **398 rows**
(277 `source-matched` + 121 `divergent`) whose lineage lives under
`engine/shared/library/sharedNetworkMessages/src/shared/`.

All 398 rows resolve to D8a units via the `lineage` method (verified with
`assign_units.Assigner.resolve`); none leak into the already-reconstructed D4 units.

## Method

Same workflow as the sharedGame / sharedObject / sharedMath chunks:

1. Seed the 60 lineage units into `src/` (all 60 present in the working lineage).
2. Split the 398 rows into 15 file-grouped batches (≤32 fns each).
3. Dispatch `general` subagents (read-only) to compare each decompiled target
   (`<decomp-vault>/decompiled/<AABB>/<AABBCCDD>.c`) against the lineage
   function body, with the standard decompiler-quirk list, TAG token-pasting note,
   and reborn-drift warning. Batch 07 died to step exhaustion once and was
   re-dispatched as two 16-fn agents.
4. Promote every MATCH row (exclude DIVERGENT / UNVERIFIABLE) with evidence
   `reconstructed:2026-12-05;reconciled:subagent-body-review`.

## Result

| verdict | count | disposition |
|---|---|---|
| MATCH | 379 | promoted → `reconstructed` |
| DIVERGENT | 18 | left as-is (`source-matched`/`divergent`) |
| UNVERIFIABLE | 1 | left as-is |
| **total** | **398** | |

## Divergences (left un-promoted)

Every divergence below is a **genuine version skew**: the target binary
(`SwgClient_r-0.0.119.798`) was built from a source revision *older* than the
lineage. In each case the pristine upstream matches the working lineage, so this
is **not** reborn drift — the target matches *neither* tree.

### Class members added after the target build

- **PlayClientEffect\* destructors** `0x00522B60 / 0x00522C50 / 0x00522D20`
  (Object / ObjectTransform / Loc): target frees one fewer member — the trailing
  `m_label` string is never deallocated. Lineage (and pristine) have 4 members;
  target has 3.
- **MapLocation `m_size`** `0x00ACF050 / 0x00ACEED0 / 0x00ACEF50 / 0x00ACF150`
  (ctor / default-ctor / copy-ctor / operator=): lineage `MapLocation` has a
  `float m_size` (MapLocation.h:49) initialized/copied in all four; the target
  never writes offset 0x20 and the 7-arg ctor even lacks the `size` parameter.
  The target class predates `m_size`. (The dtor `0x004B8590` and archive
  get/put `0x00B1B640 / 0x00B1B6B0` still MATCH — they archive only 7 fields.)
- **LoginClientId `guid`** `0x00ACA5E0` (~LoginClientId): source implicit dtor
  destroys 4 `AutoVariable<std::string>` members (id, key, version, guid); the
  target dtor (disassembly-verified, vftable 0x15EAC84) destroys exactly 3
  (0x38/0x48/0x58). Target's LoginClientId lacks `guid`.
- **MessageQueueCombatSpam** `0x00B1B720 (get) / 0x00B1B970 (put)`: target object
  is 0x58 bytes (~8 members); lineage class is ~192 bytes (~30 members: adds
  attacker/defender positions, weaponName, armor, ~20 damage fields,
  critical/glancing/proc/spamType). Different (older) class version — the
  pre-pass `source-matched` status does not hold.
- **ShowFlyText** `0x00B1DE60 (get) / 0x00B1E0A0 (put)`: decompiled lacks the
  `outputTextOOB` (Unicode::String) read/put and the `outputTextId.isValid()`
  branch; put writes the trailing color/flag scalars as 1 byte where lineage
  writes `flags` as uint32.
- **SpatialChat** `0x00B1BA00 (get) / 0x00B1BC40 (put)`: decompiled reads/writes
  the scalar block as 2/2/2/1/1 bytes with no uint32 `flags` field, vs lineage's
  flags(4)/volume(2)/chatType(2)/moodType(2)/language(1).
- **CmdStartScene** `0x00ACA000` (~CmdStartScene): target frees 6 members;
  lineage/pristine have 8 (missing `startYaw`, `serverEpoch`). Already flagged
  divergent in the registry.

### Registrations / containers added after the target build

- **SetupSharedNetworkMessages::install** `0x00AC8780`: target is missing many
  `::install()` calls (BuffBuilderChange/Start, IncubatorCommit/Start,
  MessageQueueSelectProfessionTemplate, SelectCurrentWorkingSkill,
  ChangeRoleIconChoice, CreateSaga, CyberneticsChangeRequest, CyberneticsOpen,
  PushCreature, ShowCombatText, SlowDownEffect, QuestTaskLocation,
  SpaceMiningSellResource) and ~14 `registerControllerMessageHandler` calls; it
  has an **extra** `MessageQueueWeaponRanges::install()` not in the lineage. The
  registrations that *are* present match. `remove` (`0x00AC89B0`) matches exactly.
  Pristine is byte-identical to the working lineage (`cmp` → IDENTICAL).
- **ControllerMessageFactory** `0x00B0CFC0 (registerControllerMessageHandler) /
  0x00B0D200 (allowFromClient)`: target treats `s_allowFromClient` as a
  `map<int32,bool>` (find-or-insert + write value at node+0x14; getter reads the
  stored byte). Lineage *and* pristine both use `std::set<int32>` with
  insert/erase and a presence check. Observable getter result is equivalent, but
  the body logic differs.

## Struct-layout caveat (bodies still MATCH)

- **ObjectMenuRequestData**: the binary's member layout is
  `id@0, parent@1, menuItemType@2 (1 byte), flags@3, label@4, labelId@0x10`,
  whereas the source (identical in lineage and pristine) declares
  `uint16 m_menuItemType` → `menuItemType@2-3, flags@4, label@8`. The binary's
  scalar block is 4 bytes vs the source's 8. This is a struct-definition
  difference (binary compiled with `m_menuItemType` as 1 byte), consistent across
  the whole TU. It does **not** change any function-body verdict — all bodies
  implement the source logic with correct constants — but the header's
  `uint16 m_menuItemType` does not match the compiled binary's layout. Flagged
  for the struct-level reviewer.

## UNVERIFIABLE (left un-promoted)

- `0x00B16130` (MessageQueueMissionListResponseData scalar deleting destructor):
  compiler-generated, no explicit lineage source body; the decompiled body shows
  a conditional `operator delete` (`param_1 & 1`). Three other reviewers judged
  the identical pattern a known decompiler artifact (MATCH), so this is a
  **candidate for promotion on manual confirmation**, left un-promoted here to
  stay conservative.

## Verification

- `symbols.py check`: **161123 rows, 0 errors.**
- `recomp_plan.py` regen: sharedNetworkMessages `reconstructed` 1234 → **1613**
  (+379). 55 of the 60 D8a units now hold reconstructed functions and revert to
  their historical **D4** milestone; the **5 remaining D8a units are exactly the
  all-divergent ones** — MapLocation.cpp (4 m_size fns),
  MessageQueueCombatSpamArchive.cpp (2), MessageQueueShowFlyTextArchive.cpp (2),
  MessageQueueSpatialChatArchive.cpp (2), MessageQueueMissionListResponseData.cpp
  (1 UNVERIFIABLE). The other 8 divergences live in units that also hold MATCH
  fns (PlayClientEffect*, CmdStartScene, ControllerMessageFactory, LoginClientId,
  SetupSharedNetworkMessages::install), so those units are D4 with the divergent
  fns left un-promoted.
- Registry diff: exactly 379 rows changed in place (status/area/unit/evidence);
  the 19 un-promoted rows untouched.

## Disposition of the 19 un-promoted fns

All 18 DIVERGENT + 1 UNVERIFIABLE are **version skew** (target binary older than
the lineage), not reborn drift. Promoting them would require reverting the
lineage source to the target's older revision — a user decision in the same
class as sharedInputMap / OsNewDel.cpp / SseMath.cpp. They are left
`source-matched`/`divergent` and documented above. `0x00B16130` is a
compiler-generated deleting destructor that three reviewers judged a MATCH
(`param&1` artifact); it is a candidate for promotion on manual confirmation.