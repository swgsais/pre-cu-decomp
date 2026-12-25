# Hooks that call the wrong vtable slot (2026-12-25)

Static result. The client was not run for this finding.

## Correction to the 2026-12-08 gate result

`2026-12-07-hybrid-client-hook-gate.md` records the avatar-creation transition as
passing with 2,937 hooks. That is not valid. The gate sent one Enter, which the client
swallowed, so the transition was never tested. With `--advance` pressing Enter until the
screen changes (`3f24ac5`), the unhooked client passes and the 2,937-hook set **fails**.

A second bisect with the corrected gate stopped partway. It named one culprit,
`0x0086B110 TextureRendererShaderPrimitive::getVertexBufferSortKey`. For the next one it
had narrowed the list to `0x0086B2A0`, `0x0086BDC0` and `0x0086C280` when it ended.

## Cause of the TextureRendererShaderPrimitive failures

The reconstructed `ShaderPrimitive.h` declares `virtual float getRadius() const` between
`getPosition_w` and `getDepthSquaredSortKey`. The target has no such slot:

| | Target | Reconstructed header |
|---|---|---|
| Slots in `ShaderPrimitive` | 19 (`0x015E385C`, `data/rtti/vtable_slots.csv`) | 20 |
| `getDepthSquaredSortKey` | `+0x14` | `+0x18` |
| `getVertexBufferSortKey` | `+0x18` | `+0x1C` |
| `prepareToDraw` | `+0x1C` | `+0x20` |

`TextureRendererShaderPrimitive` forwards each call to an inner primitive that the original
client created, so its vtable has the target layout. The replacements use the header's
layout and land one slot late:

- `getVertexBufferSortKey` (`0x0086B110`) calls `prepareToDraw`.
- `prepareToDraw` (`0x0086B170`) calls `draw`.
- `draw` (`0x0086B180`, already denied) would call `setCustomizationData`.

`getPosition_w` sits before the extra slot and matches the target (`+0x10` on both
sides), as expected.

Observed: the slot counts and the displacements in both binaries. Inferred, not yet
tested in the client: that this explains the crash. `Iff::seekWithinChunk` and
`TreeFile::SearchTOC::getPathName`, denied in the earlier bisect, are not explained by it.

## The same check over every active hook

`tools/python/hook_vslot_check.py` compares the displacements of indirect calls in each
original function and its replacement. It needs no client run and takes a few seconds.

| Result | Hooks |
|---|---|
| No slot calls on either side | 2,414 |
| Same slots, same order | 345 |
| Same number of calls, different slots | **93** |
| Different number of calls | 79 |
| Not checked (address missing from the function table) | 3 |

The 93 are in `data/recomp/hook_vslot_shifted.tsv`. The clearest groups are
`TextureRendererShaderPrimitive` (+4), the `Appearance` family (mostly +4), `TerrainObject`
(+0x10 to +0x18), `ProceduralTerrainAppearance`, `TangibleObject`, `BoundaryPoly` and
`AffectorFlora*`. A row is a lead, not proof: a few may only be reordered instructions
or data members read as slots (for example `CuiWorkspace::updateGlowRect`). The 79 with
a different number of calls were not reviewed.

These hooks passed the galaxy-list gate, so that gate does not catch a wrong slot in code
it never reaches.

## Next

1. Remove `getRadius` from the virtual slots of `ShaderPrimitive` and its overrides, then
   rebuild and rerun this check. The nine `TextureRendererShaderPrimitive` rows should clear.
2. Repeat for `Appearance` and `TerrainObject`, comparing each header with
   `data/rtti/vtable_slots.csv`.
3. Until a class is fixed, keep its shifted hooks out of `hook_allow.txt`. The list is
   unchanged here because a change needs a gate pass.
4. Run the check before every gate run.
