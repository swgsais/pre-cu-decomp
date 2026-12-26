# Building against STLport, and matching class layouts

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 in `docs/re-tool-setup.md`.

## Result

With 2,618 hooks installed the client reaches character creation, does not crash, and shows the
same picture as a run without hooks. An unhooked control run passes the same gate, so earlier
crashes came from our hooks.

| | Before | After |
|---|---|---|
| Hooks with a wrong field offset | 690 | 205 |
| Hooks with a wrong vtable slot | 65 | 60 |
| Hooks with wrong argument bytes | not checked | 12 |

STLport alone took the field count from 690 to 513. The class repairs below did the rest.

## Four faults that make a hook unsafe

1. **Vtable slot.** `docs/findings/2026-12-25-hook-vtable-slot-shift.md`.
2. **Field offset.** `docs/findings/2026-12-26-hook-field-offsets.md`.
3. **Library layout.** Containers held by value have the layout of the library the code was built with.
   The rebuild now uses STLport 4.5.3 (`src/external/3rd/library/stlport453`, CMake option
   `SWG_STLPORT`, on by default). `tools/python/stlport_wrap.py` writes the small headers that let
   it sit on top of a current compiler.
4. **Argument bytes.** A `thiscall` or `stdcall` function removes its own arguments. If the replacement
   removes another number of bytes, the stack is wrong after the call and the crash appears in
   unrelated code. `tools/python/hook_ret_check.py` compares the `ret` instructions.

Hooks that fail a check are in `data/recomp/hook_parked.tsv` and are no longer in `hook_allow.txt`.

## A pass is not proof

One earlier run installed 2,317 hooks and passed: alive, no crash, on the next screen. The human
figure was missing from that screen. Halving the hook list with a picture comparison as the test found
`CuiWidget3dObjectListViewer::setUnsetFlags` (0x00A52450). It set its flag bits 0xC bytes too far
on, because the rebuilt base class `UIWidget` was 0xC bytes too large. The field check had listed it
as `different`, not `shifted`, so `different` rows need reading too.

`hook_login_gate.py --control <png>` now compares the figure with a capture of an unhooked run.

## Later-era members

The seed source is newer than the target. Its classes carry members the target lacks, and each
one moves everything after it. The constructors in the target show the true layout.

| Class | Target size or end | What was wrong |
|---|---|---|
| `Object` | 0xA0 | three later members |
| `Controller` | 0xC | held-message map |
| `CuiMediator` | 0x84 | associated location, default size and location |
| `ClientObject` | 0x288 | English name, description variable, fly-text fields, packed flags |
| `TangibleObject` | 0x3C8 | ten later members; a vector of `CachedNetworkId` at 0x2F0 was missing |
| `CreatureObject` | 0x9B2 | about thirty later members; wounds vector at 0x4AC was missing |
| `PlayerObject` | jedi state last | about forty later members; commands and schematics are vectors, not maps |
| `ShipObject` | 0xDB4 | cargo hold |
| `UIWidget` | 0x101 | tooltips are held by value; scale, depth, shade and inset are later |
| `UIText`, `UIImage` | 0x19D, 0x121 | member order; text composition and drop shadow are later |
| `AutoByteStream` family | | one member vector; dirty set holds `AutoDeltaVariableBase *` |

Members that later-era code still uses are kept out of the class in a side table,
`sharedFoundation/LaterEraState.h`, keyed by the object. That code can go once it is reconciled.

Inferred, not proven: `TangibleObject::m_passengers` (0x2F0) and `m_pvpType` (0x3A4), and
`PlayerObject::m_unknown404`. Their offsets and types are observed; the names are guesses.

## Behaviour found on the way

- `CreatureObject::attributesOnSet` (0x00434A30) keeps separate damage totals for attributes 0, 3 and
  6. The seed source only tracked health.
- 0x00434A80 is the matching callback for wounds. Its three totals drive the screen flash in `alter`.
- 0x0118AB40 was named `Archive::OnDirtyCallback::onDirty`. Its body is an STLport tree insert.

## Next

1. The remaining 205 field rows: terrain, camera, collision and window classes.
2. The 12 rows with wrong argument bytes.
