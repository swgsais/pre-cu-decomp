# Source order of functions and variables, and type keys (2026-12-27)

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256
`58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

## Functions keep their source order

Observed: inside one `.cpp` file, the order of the function addresses is the order of the
definitions in the source. `tools/python/hook_line_pairs.py` uses this. It takes the line of every
symbol from throwaway objects built with line information, takes the pairs that other evidence
gives as fixed points, and pairs what lies between two of them when the counts agree.

Test: known pairs were left out and paired again. 1,196 came out right and 4 wrong. The exceptions
are mostly `const` twins, which have identical bodies. The tool pairs about 1,160 functions that no
other rule could tell apart.

Two companions work on what is left. `hook_const_pairs.py` pairs `const` twins and overloads that
only one table slot can hold. `hook_body_pairs.py` compares argument slots, offsets, constants and
calls (test: 1,149 right, 4 wrong) and runs last.

## Variables keep it too, in three groups per file

Observed on neighbouring variables whose addresses other evidence gives:

| Kind of variable | Address with rising line | Neighbours that agree |
|---|---|---|
| plain type, non-zero constant initialiser | rises, initialised data | 126 of 126 |
| plain type, zero initialiser | rises, zero-filled data | 428 of 438 |
| no initialiser, or an object with a constructor | falls | 2,081 of 2,141 |

The variables of a group are packed: the next address is the last one plus or minus the size.
`tools/python/hook_data_order.py` places a variable when the placed neighbours bound it and exactly
one free address inside is used by the originals of all its users, or when the sizes lead to the same
address from both sides.

Test: a third of the known variables was hidden and placed again, three times. About 2,700 came out
right and 5 wrong; about a third of the hidden ones stayed unplaced. The stage places 809 more
variables.

The bind step had also dropped symbols that seemed to overlap. The overlap was padding: our compiler
starts a 12-byte container at a multiple of 16. The step now cuts padding, and it refuses a number at
an address that its size does not divide.

Together these brought the functions that are blocked by data of our own from 2,036 to 1,434.

## Messages are keyed by the address of a type name

`TransceiverBase::getGlobalReceiverInfo` (0x00AC3AC0) looks receivers up in a map keyed by the
pointer that `type_info::name()` returns. A rebuilt function passes the type descriptor of our own
module, so a receiver it connects is stored under another key, and a message that original code emits
never reaches it. Nothing crashes.

This is why `SwgCuiClusterSelection::performActivate` (0x00C7A180) alone left the test client on a
dark screen although its body matches. `tools/python/hook_type_map.py` matches the descriptors by the
name text they hold (2,686 of 2,890) and the bind step points our code at the original's. With that
the function passes: figure difference 5.0 and a normal picture.

## Later additions found through argument sizes

| Class | Original | Later source |
|---|---|---|
| `DynamicVariable` | type, value and position, 0x14 bytes; every read parses the value | adds a cached value, 0x20 bytes |
| `MessageQueueShipHit` | up vector, type, two integrity values | adds the hit location; the original client finds the point itself with `findPlayPoint_o` (0x00571360) |
| `AutoCommManager` | every trigger has a radius of 80 m (0x45C80000 = 6400 = 80 squared) | 100 m, or the extent radius for a ship with one hardpoint |
| `ShipComponentWeaponManager` | separate `bool` fields, no beam column | a flag word and a beam column |

The default and the `int` constructor of `DynamicVariable` leave the position unset. The default one
leaves the type unset as well.

## Not explained yet

- `CuiDataDrivenPage::SubscribedProperty` (0x00A7E570) and
  `HyperspaceManager::HyperspaceLocation` (0x011F2D20) are copy constructors in the original. Our
  compiler inlines them, so there is no symbol to pair.

## Text line spacing

`UITextStyle::SetProperty` (0x011016C0) stores the parsed line height as it is. The later source adds
one pixel for Japanese text. The test missed this at first: the rebuilt function compared property
names with our own copies, so it never took the branch. Binding more variables made it take effect,
and the text lines moved from 13 to 14 pixels apart. The picture check now measures the line spacing.
A function that passed before therefore has to be tested again when more of its variables are bound.
