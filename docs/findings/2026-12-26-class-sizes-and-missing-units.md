# Class sizes, short functions and units that were never imported

Target: `SwgClient_r.exe` 0.0.119.798 (SHA-256 `58012e57...22b2a8`). "Observed" means read from the
target's bytes or from a login test; everything else is marked as inferred.

## A login test can pass a hook that damages memory

A network hook, `ConnectionServerConnection::onReceive` 0x0069B510, passed its login test and then
crashed later runs now and then. The functions tested after it were blamed instead. Observed cause:
our class had one more member (a later-era packet queue at offset 0x10C) than the original, whose
last field is at 0x109. The original allocates 0x110 bytes, so the hook read four bytes of padding
that nothing ever writes. The field check had called the row `different`, its weak verdict.

Two checks came out of this:

- `tools/python/hook_size_check.py` reads the constant pushed for `operator new` before each
  constructor call, in the original and in our DLL. In the first run 628 classes had the same size
  and 93 a different one. After the rebuild below: 667 the same, 91 different.
- `tools/python/hook_beyond_check.py` fails a function that uses an offset at or past the original
  allocation size, or, when no allocation was found, past the last field any original function of
  the class uses.

51 functions that were already live failed the second check, although every earlier login test had
passed with them. They were taken off the live list. A 52nd, 0x0126AFB0, was live under a wrong
name: it is `BaseExtent::intersect(Vector const &, Vector const &)`, not
`HeightData::Segment::setPoint`.

The picture score of the login test also proved noisy: one and the same hook set scored between 2.0
and 8.8. A single high score is no evidence against a hook, so the test runner repeats it, and it
tests the accepted set alone before it blames a function.

## Functions of one to four bytes

Functions start on 16-byte boundaries and the linker fills the gaps with 0x90, so a five-byte jump
fits over nearly every function that is itself shorter (1,146 of 1,147 rebuilt ones).
`gen_hooks.py` now accepts them when every byte up to va+5 is filler and no function starts there.
`hook_tiny_check.py` compares their bytes; the last round has 1,045 the same and 16 different.

## Units that were never brought in

About 1,400 registry rows had a name and a lineage path but no source, because their files had never
been copied into this tree. 116 files were added. 105 compiled as they were; the other 11 used
later-era functions and were changed to the Pre-CU form, each change with its original address in a
comment. `mark_units.py` marked 1,337 rows as reconstructed. That says source exists, not that it
matches: the static checks and the login test decide that. The rest of those files is not reviewed.

## Variables

`hook_global_map.py` has a new stage. A string literal that a function uses exactly once marks the
same place in the original and in the rebuilt copy, so the unknown variables between two such places
can be paired. It placed 396 variables without moving or losing an earlier one. These rows are
inferred. Several were later confirmed by addresses that were read from the disassembly separately.
`hook_safety.py` no longer counts a read-only constant defined in the library as missing data.

## Rebuilt groups

- Graphics API table: seven later-era entries moved behind the original end (0x1A0) and one missing
  entry added at 0x10C. The order was read from every use of the table pointer 0x01922E6C.
- `SkeletalAppearance2` (0x18C bytes), `UIManager` (0xF8), `UIList` and `UIPie` (0x150) and
  `UIImageStyle` (0x30) have the original layout.
- Archive auto-delta templates: `touch` is inline and values go through the reference form of
  `put` and `get`.

## State

| | before | now |
|---|---|---|
| functions in the hook table | 21,987 | 24,417 |
| pass every static check, wait for the login test | 11,163 | 13,566 |
| live | 9,225 | 9,317 |

1,851 functions fail at least one static check. That counts each function once, over all checks; the
1,911 reported before was counted differently, so the two do not compare. 157 of the failing ones are
live: 90 fail the callee check and 76 the shape check (some fail both). They passed the login test,
which, as shown above, does not prove them right.

The live list passed the login test on the new build in two runs out of two, and the list without
the newest 155 functions in two out of two.
Correction: the first version of this page gave 1,668 failing functions, which was a wrong sum, and
said the 15 functions below were parked when the step that parks them had failed. None was live.

Parked for review: 15 functions whose source is known to differ (saddle manager, bug-report streams,
schematic weights, resource names, snapshot unload).

## Second pass: twelve classes at the original size

The allocation in the original gives the size. The constructor writes, the control names it looks up
and the loader versions show which member is later-era.

| class | original | was | removed |
|---|---|---|---|
| AffectorRiver | 0x2610 | 0x2614 | water type and load version 0006; it saves version 0005 |
| PlaySkeletalAnimationAction | 0x18 | 0x1C | initial appearance check |
| PlaySkeletalAnimationActionTemplate | 0x24 | 0x28 | special attack effect variable and load version 0003 |
| SwgCuiLoadingSpace | 0xA4 | 0xAC | escape button and default background page |
| SwgCuiOpt | 0x9C | 0xA0 | separate keymap window and the later options page |

The other seven are UIComboBox, UISliderbar, UITabbedPane, the network class, SwgCuiAuctionListPane,
BoundaryRectangle and BoundaryPolygon. 679 classes now have the original size, 79 do not and 24 are
unclear.

`SwgCuiOpt` saves the options on every tab change and when the window closes (0x00D59570, 0x00D594A0).

## The login test could skip a page

One run of the new build failed the picture check with a score of 35. The screenshots show an intact
picture of the next page: the first Enter took longer than eight seconds, the test took it for a lost
key and pressed again. The test now waits up to 20 seconds before it presses again. Earlier picture
failures without a crash, such as 0x004636E0, can have the same cause and are being tested again.

| | before | now |
|---|---|---|
| functions in the hook table | 24,417 | 24,460 |
| live | 9,317 | 10,579 |

The live list of 10,579 passed five login tests out of six; the sixth is the skipped page above. The
new waiting time itself has not been used in a run yet.

## Third pass: seventeen more classes

Same method. Now at the original size: ClientDataFile::Wearable, ClientLocalWaterManager and its
LocalShaderPrimitive, ClientProceduralTerrainAppearance::ShaderCache,
ClientProceduralTerrainAppearanceTemplate::PreloadManager, CuiNotepad, FilterBitmap,
FireProjectileActionTemplate, FreeCamera, GrenadeLobAction and its template, ObjectWatcherList,
ShaderImplementation, ShaderImplementationPass, ShadowBlobObject, StaticShader and XmlTreeDocument.
696 classes have the original size, 63 do not and 24 are unclear.

Ribbon water in the terrain appearance is later-era and was removed with its users.

Four functions fail the callee check that did not fail before: 0x005FDF50, 0x0084AE30, 0x0085C590
and 0x013BC850. None is live. They call one-line accessors that have no name in the registry yet.

The live list stays at 10,579 functions. A list with 1,375 more was tried and taken back: the client
logged in and the test reported a pass three times out of three, but the screenshots show black patches
on the face, hands and trousers and flat lighting on the shirt. The old list on the same build draws the
figure correctly. At least one of the 1,375 functions is wrong and has to be found.

The picture score did not stop this. It was 2.0 for the old list and 7.5, 10.1 and 10.5 for the new one,
all below the limit of the test. The score limit has to come down, and the pictures have to be looked at.

| | before | now |
|---|---|---|
| functions in the hook table | 24,460 | 24,496 |
| live | 10,579 | 10,579 |
