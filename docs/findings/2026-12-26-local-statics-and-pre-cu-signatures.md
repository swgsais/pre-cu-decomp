# Local statics, units we never built, and more Pre-CU signatures

Date: 2026-12-26. Target: SwgClient_r 0.0.119.798 (SHA-256 in `config/target.lock.json`).

## Problem

Three things kept paired functions out of the hook table after the UI pools and name constants
were done:

1. A function with a local static (`static const StringId s (...)` inside the body) was always
   unsafe. Our build guarded the static with the thread-safe scheme of the current compiler, which
   can never share the original's guard, so original and rebuilt code would each construct the
   object once.
2. 383 hooks could reach a call to a symbol nobody defines. Most of them shared a handful of
   symbols whose source file is not in the build.
3. A number of functions still had the later-era argument list or body.

## Observed in the target

### The guard of local statics is one byte with one bit per static

| evidence | address |
|---|---|
| `CuiCombatManager::getConMessage` reads byte 0x0192860C, tests bits 1, 2, 4, 8, 0x10 and 0x20 in declaration order and sets each before it constructs the static | 0x008C9940 |
| `CreatureObject::getCommands`: `mov cl,[0x0190890C]`, `mov al,1`, `test al,cl`, `or dl,al`, `mov [0x0190890C],dl` (the bit sits in a register) | 0x00432420 |
| `UdpLibraryMT::getMutex`: the same register form on byte 0x0199D478, object at 0x0199D460 | 0x012BC560 |
| `ClientObject::getDescriptionStringId` uses flag byte 0x0191346C; the bool `ms_viewer` of the same file is at 0x0191346D | 0x00557110 |

The current compiler produces the same scheme with `/Zc:threadSafeInit-`: one flag word
`?$S<n>@...` per function scope, bit k for the k-th static. The word is four bytes in our build.
Our code reads and writes four bytes at the original's flag byte and changes bits 0 to 7 only.

### Pure virtual destructors have a body

The vtable of `CuiMediatorFactory::ConstructorBase` at 0x015EECA4 holds `_purecall` (0x0131E19D)
in all six slots. The destructor is declared `= 0` and every `Constructor<T>` destructor still
runs it, so a body must exist. Our tree had the declaration only; the same holds for
`UILoaderExtension`. 161 hooks reached one of the two undefined destructors.

### Signatures and bodies

| function | address | Pre-CU form |
|---|---|---|
| `CuiCombatManager::getConMessage (enemy, message)` | 0x008C9910 | zeroes a `UIColor`, calls the next one with the message pointer |
| `CuiCombatManager::getConMessage (enemy, color, message *)` | 0x008C9940 | ratio of target group level to player group level against 0, 0.2, 0.5, 0.8, 1.2, 1.5; strings `con_1`..`con_6` and `con_self` of table `client`; no data table; the message may be null |
| callers that want the colour only | 0x00BCF472, 0x00FFB10A, 0x00FFE33C | pass a null message |
| `CuiConversationManager::setTarget` | 0x008E7CA0 | two arguments; returns at once when the target is unchanged; opens the space conversation when the player has a ship station |
| `CuiConversationManager::onServerStopConversing` | 0x008E7E30 | one argument; no client-only closing conversation |
| `UIWidget::Center` | 0x0110CA70 | no arguments, both axes |
| `UIWidget::SetSize` | 0x011061E0 | no diagonal lock |
| `UIWidget::GetUserModificationType` | 0x01107770 | no move forwarded from a child, plain resize margin |
| `UIWidget::ProcessUserMouseMove` | 0x01106FE0 | a move adds the difference and clamps to the parent |
| `UIWidget::ProcessUserMessage` | 0x01107630 | no move accepted from children |
| `UIWidget::GetMouseCursor` (two) | 0x0110C4D0, 0x0110C4F0 | no "default cursor when not modifying" test |
| `CuiMessageBox::layout` | 0x00896670 | only the runner sets a required width |
| `CuiMessageBox::OnButtonPressed` | 0x00896920 | does not store the name of the pressed button |
| `CreatureObject::getRunSpeed` | 0x004388A0 | one function: vehicle top speed, or the player's value on the player's mount, times movement scale and percent |
| `CreatureObject::getWalkSpeed` | 0x00438950 | the same with half the vehicle top speed |
| `CreatureObject::getMovementScale`, `getMovementPercent` | 0x00438A20, 0x00438A70 | the player's value when this creature is the player's mount |
| `CreatureObject::getMaximumWalkSpeed` | 0x00431920 | forwards to `getWalkSpeed` |
| `CreatureObject::getMaximumTurnRate`, `getMaximumAcceleration` | 0x00431780, 0x00431840 | vehicle dynamics on a vehicle, else the template value by walk or run |
| `CreatureObject::getState`, `setState` | 0x00435250, 0x004352C0 | combat is an ordinary bit of the state word |
| `CreatureObject::setAppearanceTransformModifiers` | 0x004355B0 | pitch modifier for a held ranged weapon, no aiming flag |
| `CreatureObject::clientGrantCommand`, `clientRevokeCommand` | 0x00432650, 0x00432690 | forward to the player object |
| `PlayerObject::clientGrantCommand`, `clientRevokeCommand` | 0x0065F2D0, 0x0065F340 | the command list lives in the player object |
| `WearableEntry` | 0x00B948E0..0x00B94CA0 | 0x20 bytes, four fields; the archive functions read and write four fields |
| `Camera::setup` | 0x00767700 | the original field-of-view formula |

32 `UILowerString` property names of the later-era UI have no text in the target (list in
`build/laterprops.py` output: 14 classes); their branches in `GetProperty`, `SetProperty` and
`GetPropertyNames` are gone.

Data seen in `CuiConversationManager`: the four transceivers sit 0x38 bytes apart in reverse
declaration order (`conversationEnded` 0x0192AEEC, `targetChanged` 0x0192AF24,
`responsesChanged` 0x0192AF5C), the emitter pointer at 0x0192AEE8, the response vector at
0x0192B8F0.

## What changed in the tools

- `recomp/CMakeLists.txt`: `/Zc:threadSafeInit-`, `_USE_32BIT_TIME_T`, two support units for the
  destructor bodies.
- `hook_global_map.py`: a guard stage. A flag word maps to the original's when both functions hold
  the same number of flag words in the same order and test and set the same bits in each. The
  statics of such a function then map by position on one vote. It also drops a symbol that was
  hand-placed elsewhere, and the weaker claimant of an address two symbols were voted onto (the
  bind step drops every symbol of a shared address, so one weak vote had unbound a good variable
  and taken ten live hooks out of the table).
- `hook_bind_list.py`: a flag word counts as one byte in the overlap test.
- `gen_hooks.py`: a row of `pair_manual.tsv` whose symbol the library does not define binds the
  unresolved reference to the original (`SaddleManager::getSaddleObjectFromMount`,
  `ContainerInterface::getContainedByObject`: their units are not in the build).
- `hook_cdecl_check.py`: compares the argument bytes a cdecl caller of the original pushes with
  the rebuilt signature.

## Result

| | before | after |
|---|---|---|
| functions that pass every check and wait for the login gate | 11,900 | 12,843 |
| data symbols placed at an original address | 2,148 | 3,479 |
| flag words of local statics placed | 0 | 235 of 305 functions that use one |
| hooks that reach an undefined symbol | 383 | 193 |

Login gate on the new build: pass with the 7,547 live hooks, and pass three times (figure difference 2.0, 6.3, 2.0) with 1,678 more that the seventh group wave had accepted on the build before. 9,225 hooks are live.

## Inferred, not observed

- Which static a guard bit stands for is taken from the declaration order of our source. The check
  only proves that both functions use the same number of bits.
- The statics of a function with several of them map by the order both functions first use them.
- `getContainedByObject`: which of the two original bodies takes the const reference is taken from
  the header order; both bodies do the same.

## Open

- 70 functions with a flag word did not match (different inlining, or more statics on one side).
- `AttachmentData` (constructors, destructor, `set`) has no unit and no located originals; ten
  hooks wait for it.
- `__stdio_common_vfprintf` is reached by ten debug printers; the original has `vfprintf` at
  0x01322487.
