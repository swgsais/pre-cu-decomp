# Hooks that call the wrong vtable slot (2026-12-25)

Static result. The first client run came later: see `2026-12-26-hook-field-offsets.md`.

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

The table is the result before the fixes below; `data/recomp/hook_vslot_shifted.tsv` now
lists the 65 that remain. The clearest groups are
`TextureRendererShaderPrimitive` (+4), the `Appearance` family (mostly +4), `TerrainObject`
(+0x10 to +0x18), `ProceduralTerrainAppearance`, `TangibleObject`, `BoundaryPoly` and
`AffectorFlora*`. A row is a lead, not proof: a few may only be reordered instructions
or data members read as slots (for example `CuiWorkspace::updateGlowRect`). The 79 with
a different number of calls were not reviewed.

These hooks passed the galaxy-list gate, so that gate does not catch a wrong slot in code
it never reaches.

## Fixes (same day)

| Step | Shifted | Same |
|---|---|---|
| Before | 93 | 345 |
| `ShaderPrimitive` fixed | 79 | 359 |
| `Appearance` fixed | 65 | 373 |

No hook moved from "same" to "shifted" in either step. The DLL builds and its test load
succeeds. It was run in the client the next day and still crashes, in another function
(`2026-12-26-hook-field-offsets.md`).

`ShaderPrimitive`: removed the virtual `getRadius`, its overrides, and the data member
`m_radius`. Observed in the target: 19 slots; the constructor `0x00779430` writes only the
vtable pointer; `TextureRendererShaderPrimitive` reads its inner primitive at `+4`, where the
old build read `+8`; and `ShaderPrimitiveSorter::add` has no radius or clip-rectangle code, so
that code was removed too. Inferred: where `startCompositing` used the radius, the source now
uses 0.

`Appearance`: removed the virtual `getSelectionExtent` and made `renderReticle` non-virtual.
Observed in the target: 45 slots, `getExtent` at slot 5, and `getRadarShape` directly after
the single render slot 27 (`renderShadowBlob`).

## No-focus test mode

`SWGRECOMP_NOFOCUS=1` makes the hook DLL keep the client window off screen and inactive, and
take keys from a shared-memory section instead of the keyboard. `tools/python/nofocus.py`
writes the keys and captures the window, and `hook_login_gate.py --no-focus` uses both. It
refuses to start if a client is already running. Its first client run (2026-12-26) worked without
taking the focus.

## Comparing whole vtables

The slot check only sees slots a hook happens to use. Comparing every vtable the target's RTTI
gives (`data/rtti/vtable_slots.csv`) with the compiler's own layout dump finds the cause directly:
`tools/python/vtable_compare.py`. A few base classes explained most differences.

| Measure | Before | After |
|---|---|---|
| Classes whose vtable differs | 92 | 32 |
| Hooks with shifted slots | 60 | 48 |
| Hooks with shifted fields | 205 | 108 |
| Hooks with wrong argument bytes | 12 | 8 |

Main fixes, observed in the target's vtables: `Object::detachFromParent` is slot 14 (0x00B237B0),
there is no virtual `getObjectInfo`, `Controller` has no `as*` conversion pairs, and
`ClientObject::asWeaponObject`, `ClientObject::asCellObject` and `CuiMediator::loadSizeLocation`
are not virtual. `tools/python/hook_unpark.py` then returned 109 parked hooks to the allow list.
The login gate passed with 2,771 hooks listed and a picture difference of 2.1 against the
unhooked control.

## Terrain classes

The terrain classes came from the later source too. After the rewrite their layouts match the
offsets the target uses (`ProceduralTerrainAppearance` 0x1B4 bytes, its `Chunk` 0xB4,
`ServerChunk` 0xBC, `ClientChunk` 0xEC, `GeneratorChunkData` 0x584, `TerrainGenerator` 0x64).

| Measure | Before | After |
|---|---|---|
| Classes whose vtable differs | 32 | 14 |
| Hooks with shifted slots | 48 | 7 |
| Hooks with shifted fields | 108 | 79 |
| Hooks with wrong argument bytes | 8 | 4 |

`TerrainGenerator::Layer` keeps its profile data at 0x7C: the registry already named the functions
that use it (0x00B63490 to 0x00B65F80). Check the registry before removing something as later-era.
72 parked hooks returned and one (0x0084BF30) was parked until `GroundEnvironment` is done. The
login gate passed with 2,842 hooks listed and a picture difference of 2.1.

## Environment classes

`GroundEnvironment`, `EnvironmentBlock` and `Light` now have the target's layout. What the later
source had added, and the target does not have:

- `GroundEnvironment` was a singleton with sky boxes, faction environments and distant appearances.
  In the target `ClientProceduralTerrainAppearance` owns it at 0x1D0. Only the reference camera,
  the reference object, the weather index and the fog switch are static.
- `Light` (0x128 bytes) had back and tangent colours, ghost lights and a multi-cell point type.
  Its accessors are inline, so none of the three hook checks reports a wrong `Light` size.
- `ShadowVolume::renderShadowAlpha` (0x0078D990) uses the interior or exterior shadow colour only.
  `ShadowManager` has no time of day.

Hooks with shifted fields went from 79 to 69 and hooks with wrong argument bytes from 4 to 0. Nine
parked hooks returned. The login gate passed with 2,851 hooks listed and a picture difference of
1.6.

## Target status windows

`SwgCuiMfdStatusBar`, `SwgCuiStatusGround` and `SwgCuiAllTargets` were rewritten from the target's
functions (0x00E16280 to 0x00E17110, 0x00BCE260 to 0x00BD0550 and 0x00FD4FB0 to 0x00FD7260). The
later source had replaced them with skins, con icons, hover targets and a ham enhance state.

- `TangibleObject` 0x2F0 is a vector of `CachedNetworkId`. Its first entry is the target the combat
  arrow points at, so the field is now called `m_defenders`. The type is observed, the name is
  inferred. An earlier note took it for a passenger list.
- The target's attribute bars use the maximum minus the wounds. `getCurrentMaxAttribute` now does.
- `SwgCuiAllTargets` keeps inactive status pages in a list (0x88) and uses them again.

Hooks with shifted fields went from 69 to 59. Ten parked hooks returned. The login gate passed with
2,861 hooks listed and a picture difference of 2.1. The gate logs in and compares the picture; it
does not select a target, so the target windows have only been checked by layout and by reading.

## HUD window manager and later-era windows

`SwgCuiHudWindowManager` and its ground and space versions were rewritten from the target's
constructors and members. The seed had 26 window registrations, a lockable window base class and a
set of HUD actions that the target does not have.

- `SwgCuiLockableMediator` has no name, vtable or RTTI in the target. Twelve windows now derive from
  `CuiMediator` directly.
- Eleven later-era windows and pages (damage and kill meters, quest helper, voice windows and
  others) have no trace in the target and were deleted.
- The target's action ids are `static const std::string` objects, so code compares against unnamed
  globals. The static initialisers between 0x00ED4000 and 0x00EDB570 give the text of each global.
  With that map the HUD action handler (`SwgCuiHudAction::performAction`) could be matched branch
  by branch.
- `SwgCuiHolocron::openPage` is a placeholder. The original (0x00D56650) is not rebuilt.

Hooks with shifted fields went from 59 to 55. Four parked hooks returned. The login gate passed with
2,865 hooks listed and a picture difference of 2.0. The HUD actions themselves were compared by
reading; the gate does not press them.

## Small classes and records

Thirty-three more hooks pass the checks after this batch (2,898 live, gate PASS, figure difference 1.7). Shifted fields fell from 55 to 22. Each change below was read from the target constructor or accessors before the source was edited.

- `ResourceClassObject`: the friendly name is a plain `std::string` taken from the class-name column; there are no attribute ranges, and `setAttributesFromDataTable` is an empty virtual in the client.
- `ResourceContainerObject`: quantity and maximum quantity are plain `AutoDeltaVariable<int>`; no name string id and no display name.
- `ManufactureSchematicObject`: one more shared `AutoDeltaVariable<Unicode::String>` sits first (0x2A0). No client function reads it, so its name is a guess.
- `CollisionProperty`: two floats after the footprint, the creature template's collision length and half of it plus the z offset.
- `RadialGroup::FamilyChildData` and the dynamic flora node: width and height only, no random scale range. No hook check flagged this one, because the record is only reached through pointers.
- `StructureFootprint`: no box test rectangle. `SpaceEnvironment`: no follow camera; the constructor also sets the planet halo scale.
- `ClientDataFile` and the hover vehicle dynamics: no vehicle lightning effects.
- `CuiTurntableAdapter`: a `UINotification` that turns the viewer from the UI clock, in milliseconds; 0x013CB290 is its `Notify`.
- `CuiWidgetGroundRadar`: no background drawing and no stand-in texture. `CuiWidget3dObjectListViewer`: `m_renderObjectEffects` is a whole byte before the fit scale; the later-era members moved to the side table.
- `FadingTextAppearance`: one constructor, a heavy-text flag in one byte, opacity that falls in a straight line, no screen-space placement.
- `SwgCuiSplash`: three pages, the third chosen by locale and by the space expansion bit.
- `Quest`, `SwgCuiPlanetMap`, `SwgCuiInventory`, `SwgCuiInventoryInfo`, `SwgCuiSpaceGroupLaunch`: later-era members moved to the side table for now.

Two rows that still show as shifted are false alarms from inlining in our build: `ProceduralTerrainAppearance::Chunk::findSurface` and `GroupObject::getShipFormationSlotFromMember`. `GroupObject` itself still carries the later-era pickup timer and location after 0x38C; they go when the group window is rebuilt.

## Larger windows and the skill table

Twenty more hooks pass (2,918 live, gate PASS twice, figure difference 2.0 and 2.1). Two shifted-field rows remain and both are inlining false alarms.

- `SkillObject::SkillData` is the Pre-CU skill table, 0xDC bytes. The target reads 23 columns: NAME, GRAPH_TYPE, POINTS_REQUIRED, JEDI_STATE_REQUIRED, IS_HIDDEN, SKILLS_REQUIRED, PRECLUSION_SKILLS, XP_TYPE, XP_COST, XP_CAP, SPECIES_REQUIRED, MISSIONS_REQUIRED, SKILLS_REQUIRED_COUNT, GOD_ONLY, MONEY_REQUIRED, PARENT, COMMANDS, SCHEMATICS_GRANTED, SCHEMATICS_REVOKED, SKILL_MODS, APPRENTICESHIPS_REQUIRED, IS_TITLE, IS_PROFESSION. TITLE, PROFESSION_MULTIPLIER and FUNCTIONAL_DESCRIPTION have name strings but no reader. There is no SEARCHABLE column; the two later-era callers now test `isHidden` instead, which is a guess. Five members are constructed but never loaded, so their names are guesses and are marked in the header.
- `SwgCuiGroundRadar`: one compass top, the previous size sits after the last coordinate, no skins. `SwgCuiSpaceGroup`, `SwgCuiInventoryContainer`, `CuiMessageBox`: later-era members moved to the side table.
- `SwgCuiGroup`: a composite pointer comes first (0x88); the target adds member pages to it, ours still adds them to the page. `SwgCuiChatWindow`: a window index and a settings flag sit before the scene type; the target constructor takes (page, scene type, flag, index). `SwgCuiAuctionFilter`: a constructor flag and one more word follow the item type list version; no attribute filters. These three still need their bodies rebuilt.
- One gate run reported a figure difference of 17.6 with the same final picture; two reruns passed. The picture check can sample a frame before the figure settles, so rerun before reading a single high value as a fault.

## Overloaded virtuals and unresolved calls (2026-12-26)

**Overload order.** MSVC places overloaded virtual functions of one name in the vtable in the
reverse of their declaration order. Four headers had been "corrected" to declare overloads in
vtable order, which swapped the slots: `CrcString::set`, `Archive::AutoDeltaVector::set`,
`SpatialSubdivision::findInRange` and the `SphereTree` find groups. They now declare each group in
the lineage order. Observed: target `CrcLowerString::setString` 0x00AA32C0 calls slot 0x10 with
`(string, true)`, `CrcLowerString::operator=` 0x00AA3370 calls slot 0x0C with `(string, crc)`, and
`ClientManufactureSchematicSynchronizedUi::setCustomizationInfo` 0x00715320 calls slot 0x38 of the
`AutoDeltaVector<int>` at 0x318 with `(index, value)`. After the change the rebuilt bodies use the
same slots.

**PvP faction.** Target `TangibleObject` vtable 0x015E0504 slot 0xA0 (0x006404A0) returns the
field at 0x3A0 and slot 0xA4 (0x006404B0) returns the field at 0x3A4. `GroundScene::receiveMessage`
0x0051BD10 stores the flags of `UpdatePvpStatusMessage` at 0x3A0 and its faction id at 0x3A4, and
`TangibleObject::isSameFaction` 0x00640270 calls slot 0xA4. So the target has no virtual
`getPvpType`; slot 0xA4 is `getPvpFaction`. Registry row 0x00437F00 is renamed to
`CreatureObject::getPvpFaction`. `getPvpType` stays as a non-virtual that returns 0 (inferred: the
target has no PvP type field).

**Workspace glow.** Target `CuiWorkspace::updateGlowRect` 0x009C5CB0 tests only the focused
mediator's flag; the workspace-wide `m_showGlow` switch is later-era and moved to the side table.

**Unresolved calls.** One test run stopped when a server message with a `StringId` arrived:
`Archive::AutoVariable<StringId>::unpack` 0x00AE6C30 was live and its rebuilt body called
`Archive::get(ReadIterator *, StringId &)`, which the source defined only in the reference form, so
the call went to a trap stub. The pointer forms are now defined (target 0x012B31A0, 0x012B33C0).
A new static check lists every live hook whose rebuilt body calls a trap stub directly. It found
50 hooks reaching 42 unresolved symbols, mostly `Archive::get<T>` / `put<T>` template instances
that a unit used without seeing the type's own archive header, plus a few engine statics. Those 50
are parked with the reason `unresolved call` until the symbols resolve.

Result: all seven wrong-slot hooks pass the slot check and are live; 2,875 hooks live, 61 parked.
Login gate passed (figure difference 2.3).

**Template readers and writers.** `archive/AutoDeltaByteStream.h` declares the
stream-by-pointer templates `Archive::get<T>` / `put<T>` without a body, while most types define
only the stream-by-reference functions. `recomp/harness/archive_bindings.cpp` (build glue, not
reconstructed code) now gives 17 types that body. After it, 19 hooks still reach a trap
(`ContainerInterface`, `SaddleManager`, `CutScene`, DPVS reference counting, terrain level of
detail, `AttachmentData`, `ShipObject`, `get<char>`). Six hooks returned to the allow-list; the
other 25 are no longer offered as hooks, because their bodies now reach rebuilt globals.
2,881 hooks live; login gate passed.

## Next

1. The window classes that `vtable_compare.py` and the field check still list: the container and
   inventory windows, the radar, the group windows and the message box.
2. Run the three hook checks, `hook_unpark.py` and the gate after each group.
