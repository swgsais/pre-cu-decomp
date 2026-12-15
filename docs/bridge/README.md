# Bridges: client binary, SWGSource lineage, Core3, CU

Restoration decisions draw on four sources that never share addresses or
code. These files join them on stable identifiers (class names, message
names, command names, datatable fields), so a finding in one source can be
checked in the others.

```text
            RTTI class / vtable                 class + header path
 0.0.119.798 ───────────────────► data/crosswalk ───────────────► SWGSource lineage
  (target)                        class_source.csv                 (later client tree)
     │  │
     │  └── message class ──► data/bridge/client_messages_core3.csv ──► Core3 packet codec
     │                                                                  (pinned 6ea64f60)
     │
     └── same class + slot / code hash ──► CU sibling (0.0.140.646)
                                           data/comparison in the CU repo

 Core3 concept / field ──► docs/bridge/core3-to-swgsource-concepts.csv ──► SWGSource data/scripts
                     └──► docs/bridge/core3-combat-field-map.csv
```

## Files

| File | Joins | Key | Use |
|---|---|---|---|
| `data/crosswalk/class_source.csv` | target RTTI class → lineage definition | qualified class name | Seed reconstruction; `binary-only` = Pre-CU-only code |
| `data/crosswalk/vtable_layout_check.csv` | target vtable → lineage virtual layout | class + slot | Which headers still describe the 2005 layout |
| `data/crosswalk/vtable_repairs.csv` | lineage virtuals absent in 2005 | class + virtual name | Exact post-Pre-CU API additions |
| `data/bridge/client_messages_core3.csv` | 257 client message classes → Core3 sources | class name = Core3 file stem | Wire layouts and server-side handling to compare against the client codec |
| `data/bridge/client_behavior_anchors.csv` | hand-verified UI/combat behaviors → target VAs | VA | Behavioral contracts for skills, combat queue, toolbar, stat migration |
| `docs/bridge/core3-to-swgsource-concepts.csv` | Core3 subsystem concepts → SWGSource paths | concept | Where a Core3 behavior lands in the SWGSource server/data |
| `docs/bridge/core3-combat-field-map.csv` | Core3 combat command fields → SWGSource `combat_data` / `command_table` columns | field | Porting combat command data without importing Core3 code |

The Core3 pin lives in `config/core3.lock.json`. Core3 is AGPL; it is consulted
for behavior and field names, never copied.

## How to use a bridge

1. **Client message to server behavior.** Find the class in
   `client_messages_core3.csv`. `core3_paths` gives the Core3 codec at the
   pinned commit. Compare its field order with the client's
   pack/unpack functions (named in `symbols/functions.csv` once D4 reaches
   them). Record differences as `divergent` evidence, not as fixes.
2. **Client UI behavior to server data.** `client_behavior_anchors.csv` gives
   the client's side of a contract, such as the skill window reading live
   `SkillObject` grants. The concept crosswalk shows the server-side source
   in SWGSource and the Core3 analog.
3. **Pre-CU vs CU.** The CU decomp's `data/comparison/precu-119-798/` pairs
   functions across the two builds. A function present in both with an
   identical code hash is unchanged by the Combat Upgrade. Classes present
   only here are Pre-CU behavior to preserve.

## Status (2026-11-26)

- 257 network-message classes in the target; 109 have a Core3 codec of the same
  name. Two message types exist only in Pre-CU: `MessageQueueWeaponRanges` and
  `StatMigrationTargetsMessage`.
- 15 behavior anchors. Five were constructor anchors found by hand in an
  earlier pilot and independently re-found by the automated
  constructor/destructor pass, with identical names.

## Confidence rules

A bridge row is a navigation join. A same-name match says where to look, not
that layouts or semantics are equal. Promote a finding only with target
evidence (bytes, xrefs, runtime capture) per `docs/function-status.md`.
