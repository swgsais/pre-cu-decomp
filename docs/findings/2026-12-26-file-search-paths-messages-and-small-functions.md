# File search, path object, message classes and 910 small functions

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

Addresses and sizes below are observed in that file. Names marked as guesses in the registry stay guesses.

## Functions the inventory did not have

The function inventory misses thousands of small functions (getters, empty overrides, adjustor thunks).
Three sources named about 910 of them this round:

- class vtables paired through RTTI and read slot by slot next to ours,
- identical bodies in our build and in the original with one candidate on each side,
- string and address references of functions already named.

`tools/python/function_table.py` keeps such functions in `data/target/functions.csv` with the kind
`unlisted`. The registry grew from 161,231 to 162,147 rows.

## Overrides that did not override

Reading paired vtables shows functions present on one side only. Causes found:

- `pack` takes a pointer in this version: `virtual void pack(ByteStream *) const`. Our reference form
  in `ObjControllerMessage`, `BaselinesMessage`, `DeltasMessage` and `DebugTransformMessage` was a new
  function next to the inherited one, so it was never called through the base class.
- `SwgCuiMfdStatus` has two empty `updateDirectionArrow` overloads (0x00E16220, 0x00E16230).
- Later-era overrides removed: `ClientProceduralTerrainAppearance`, `DetailAppearance::onScaleModified`,
  `tryToPlaceItemBefore`.

## Classes brought to the original's layout

| Class | Size | Change |
|---|---|---|
| `TreeFile::SearchPathA` | 0x10 | file lookup caches, locks and counters of a later code base removed |
| `TreeFile::SearchTree` | 0x20 | same |
| `TreeFile::SearchTOC` | 0x28 | same |
| `TreeFile::SearchCache` | 0x0C | same |
| `CuiMessageBox` | 0x4C | input field, image and verify functions removed |
| `CuiDataDrivenPage` | 0xA8 | countdown timer and other later-era features removed |
| `ClientPathObject` | 0xA8 | rewritten from the original |

`DirectInput` no longer goes through SDL, and the `pathAppearance` console command, the quest helper
window and the SDL joystick unit are gone: the original has none of them.

## Check results, round 16 to round 17 (functions that fail)

| Check | Before | After |
|---|---|---|
| member offsets | 135 | 134 |
| virtual slots | 22 | 22 |
| stack bytes at return | 40 | 37 |
| called functions | 783 | 745 |
| code shape | 744 | 766 |
| texts used | 271 | 168 |

Code shape got worse by 22: most of the new failures are deleting destructors that were paired for the
first time. Class sizes: 745 equal, 21 larger, 13 smaller, 25 unclear.

## Live list

16,007 rebuilt functions run inside the original client (15,489 before). Five of five login runs with
the new list reached character creation without a crash, hair included. One run
missed the shading limits of the picture score because the figure was in an idle gesture; the model
was complete on inspection, and the old list shows the same kind of spread (figure difference 2.0 to 7.9). Set aside as
crashing: 0x00822FC0 (`CompressedKeyframeAnimation` constructor) and 0x0083AAC0 (`SpeedSkeletalAnimation` constructor). The login test covers
start-up, login and character creation only; live functions it never calls are checked statically.
