# D8a/sharedInputMap — working-lineage drift: multi-joystick feature not in target

Date: 2026-12-05
Status: **BLOCKED — needs a user decision.** sharedInputMap was NOT promoted.

## The question

While reconciling sharedInputMap, a subagent found the working lineage carries a
multi-joystick feature absent from the target. I investigated whether `MAX_JOYSTICKS=8`
is an intentional local feature or an unintended divergence.

## Determination: INTENTIONAL reborn feature, but NOT in the target

`src/engine/shared/library/sharedInputMap/src/shared/InputMap.h` (and the public header,
which is a 1-line redirect to it) has:

- `MAX_JOYSTICKS = 8` (pristine upstream and the target: **1**)
- `BindInfo.device` field + 4-arg ctor (pristine/target: 12-byte BindInfo, no device)
- `struct JoystickIdentity { std::string guid; std::string name; }` + `m_joystickIdentity[8]`
- `setJoystickIdentity` / `getJoystickIdentity` / `getJoystickSlotForNumber`
- `load_0007` / `write_0007` (TAG_JYID / TAG_JYDV), 4-arg `processButtonPress` /
  3-arg `processButtonRelease`

This is a **coherent, deliberate implementation** with polished comments ("multi-device
joystick slot management", "Stable identity of the physical device assigned to a joystick
slot", "Persisted with the input map so bindings survive replug / re-enumeration"). It was
seeded into the working lineage (`the restoration client-x64-dx11`) as part of the reborn
enhancements. **It is an intentional local feature, not an unintended divergence.**

**However, it is NOT present in the target binary (0.0.119.798).** The target's
`InputMap` default ctor (0x00AACB00) places `m_shifts` at `in_ECX[7]` = 0x1C, i.e.
MAX_JOYSTICKS=1 with no identity array — matching the pristine upstream, not the working
lineage. With MAX_JOYSTICKS=8 the `Map::joystick[8]` array and `m_joystickIdentity[8]`
enlarge `Map`/`InputMap` and shift `m_currentMap`, `m_repeat`, `m_cmds`, etc. to different
offsets than the target uses.

## Consequence

The `src/` tree's sharedInputMap code (seeded from the working lineage) does **not** match
the target: the multi-joystick functions (`write`, `load`, `processButtonPress`,
`processButtonRelease`, `getBindInfo`, `getRebindingMap`, and the Shifts/SparseMap
joystick loops) carry reborn additions the target lacks, and the member layout is shifted.
Promoting these functions would encode reborn code as if it were target code.

The subagent's reconciliation confirmed this: against the **pristine** upstream the
sub-units are 35 MATCH / 5 DIVERGENT; against the **working** lineage only 29 MATCH / 11
DIVERGENT (the 6 extra are the multi-joystick drift). The 5 "true" divergences (a
`CMD_toggleSafety`→`CMD_toggleAutoAim` rename present in both lineages but absent from the
target) are separate and real.

## Decision needed (user)

Either:
1. **Revert** the working-lineage multi-joystick extensions in sharedInputMap to the
   pristine upstream (MAX_JOYSTICKS=1, 12-byte BindInfo, no JoystickIdentity) so the
   reconstruction matches the target, then reconcile + promote; or
2. **Keep** the reborn multi-joystick feature, accepting that sharedInputMap will not
   match the target for the affected functions (and the S2 layout asserts for InputMap
   would encode MAX_JOYSTICKS=8, not the target's 1).

Until this is decided, sharedInputMap is left unreconciled (registry rows stay `named`).

## What was NOT done

No sharedInputMap functions were promoted. The four seeded `.cpp` files
(InputMap.cpp, InputMap_SparseMap.cpp, InputMap_Command.cpp, InputMap_Shifts.cpp) remain
in `src/` uncommitted-or-committed-but-unpromoted; the registry is unchanged for them.