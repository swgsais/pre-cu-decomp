# D8a pristine revert — completing the three parked items

Date: 2026-12-06
Status: **DONE.** The three previously-blocked areas are reconciled and promoted.

## Decision

The user chose **revert the working-lineage drift back to pristine** for the three
parked items (sharedInputMap, sharedMemoryManager/OsNewDel, sharedMath/SseMath),
then complete their reconciliation. The working-lineage extensions (reborn
multi-joystick feature, modernized operator new/delete, SSE intrinsics rewrite)
are NOT in the target 0.0.119.798; the target matches the pristine upstream.

## What was reverted

Eight `src/` files that carried working-lineage drift were replaced with the
pristine upstream versions (`<lineage-upstream-src>`). After the
revert, all 16 tracked files across the three areas are byte-identical to
pristine:

| file | drift removed |
|---|---|
| sharedInputMap/src/shared/InputMap.cpp | multi-joystick (MAX_JOYSTICKS=8→1, identity array) |
| sharedInputMap/src/shared/InputMap.h | JoystickIdentity, BindInfo.device, load_0007/write_0007 |
| sharedInputMap/src/shared/InputMap_Command.cpp | appendMessage 4-arg→3-arg signature |
| sharedInputMap/src/shared/InputMap_SparseMap.cpp | multi-joystick loops |
| sharedMath/src/win32/SseMath.cpp | intrinsics rewrite → x86 `__asm` |
| sharedMath/src/win32/SseMath.h | `_mm_prefetch` → `prefetchnta` asm |
| sharedMemoryManager/src/win32/OsNewDel.cpp | plain-C++ → naked-asm operator new stubs |
| sharedMemoryManager/src/win32/OsNewDel.h | modernized → pristine declarations |

The remaining 8 files in the three areas were already identical to pristine
(no drift), so no change.

## Method

Proven D8a workflow. 7 subagent body-review batches against the now-pristine
`src/` (5 sharedInputMap batches of 16/16/18/16/21, 1 OsNewDel batch of 10,
1 SseMath batch of 5). Every worklist VA covered exactly once. The template
DRIFT rule was overridden: `src/` IS pristine, so target-vs-`src/` agreement is
a MATCH; the working lineage was not consulted.

## Result

| area | worklist | promoted (MATCH) | DIVERGENT |
|---|---|---|---|
| sharedInputMap | 87 | **81** | 6 |
| sharedMemoryManager / OsNewDel.cpp | 10 | **10** | 0 |
| sharedMath / SseMath.cpp | 5 | **5** | 0 |
| **total** | **102** | **96** | **6** |

`recomp_plan.py` regenerated; `symbols.py check` → **161123 rows, 0 errors**.

## Divergences (6 rows, all version skew — left `named`)

All six are genuine target-vs-source differences (the target binary predates the
source change), not drift. Per house convention they stay `named` with their
original evidence (cf. sharedObject 39 / sharedFile 6 leftovers); the divergence
is recorded here, not in the registry status.

1. **0x00AAE470 `InputMap::handleInputReset`** — target fires `resetEvent` only
   (4 `EventData::execute` calls, all `this=cmd+0x58`); pristine sends a
   `resetEvent`+`releaseEvent` pair (8 calls). Verified three ways (decompiled C,
   binary disassembly at file offset 0x6AE470, command-layout pinning).
2. **0x00AB2130 `loadShiftStuff<SparseMap::Button>`** — target lacks the
   `CMD_toggleSafety`→`CMD_toggleAutoAim` rename present in pristine.
3. **0x00AB22A0 `loadShiftStuff<SparseMap::Axis>`** — same missing rename.
4. **0x00AB2410 `loadShiftStuff<SparseMap::Slider>`** — same missing rename.
5. **0x00AB2580 `loadShiftStuff<SparseMap::PovHat>`** — same missing rename.
6. **0x00AB0AC0 `load_buttons`** (InputMap_Shifts.cpp) — same missing rename.

The rename is the known TRUE target-vs-lineage divergence already flagged in
`docs/findings/2026-12-05-d8a-sharedinputmap-drift.md` and the
reconcile-lineage-vs-pristine skill (string count 0 in the target).

## Notable confirmations

- **MAX_JOYSTICKS=1 confirmed throughout the target**: Repeat ctor memsets 64 B
  (1 joystick), InputMap ctors run the joystick loop once, `__ehvec_ctor` shows
  count 1, expandSparseMap has no outer joystick loop.
- **OsNewDel**: the 5 operator-new stubs decompile to thin `localAllocate`
  (0x00AC15A0) calls — the decompiler's representation of the pristine
  `__declspec(naked)` `_asm` stubs; the working lineage (direct
  `MemoryManager::allocate`, owner=0) is NOT what the target does. The 4
  operator-delete overloads match the plain-C++ source directly.
- **SseMath**: canDoSseMath checks CPUID feature bits 0x02000000/0x01000000;
  the rotate*/skin* functions match the pristine `__asm` SSE math semantically
  (sret hidden pointer, w=1.0f/0.0f staging, `+=` accumulate variant).
- **Iff tags** verified by expansion: IMAP=0x494d4150, 0006=0x30303036,
  CMDS=0x434d4453, NAME=0x4e414d45, SHFT=0x53484654, CMD=0x434d4420, etc.
- **Struct layout** consistent with pristine: BindInfo 12 B {shiftState,type,
  value}, SparseMap Button/Axis/Slider/PovHat 8 B {id,cmd}, Shifts::Button 12 B
  {button,cmd,bits}, Command 0x70 B.

## Verification

- 102/102 worklist VAs covered; 96 promoted, 0 missing unit files.
- `symbols.py check` → 161123 rows, 0 errors.
- Working tree: 8 reverted `src/` files + `symbols/functions.csv` + regenerated
  `data/recomp/` and `recomp/` plan artifacts.