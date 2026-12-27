# Shifted number lists, changed limits and later community edits

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.
Addresses and values are observed. Names come from the later source and are inferred unless a string or RTTI proves
them.

## Numbered lists

A later version that adds an entry in the middle of a list shifts every number after it. The numbers are visible in
name tables and in constants passed to other modules, so each list can be checked against the original.

- Window types: no web browser type.
- Texture formats: no `TF_L_8`.
- Creature states: 34 names.
- Command errors: no "not a skill-free template" entry.
- Network version text: `20050408-18:00`.

## Limits

| What | Original | Later source |
|---|---|---|
| Default far plane, ground / space | 512 / 8192 | 8192 / 16384 |
| Far plane range that drives the shadow distance | 512 to 2048 | 1024 to 4096 |
| Volumetric / simple shadow distance | 512 / 256 | 2048 / 1024 |
| Smallest object that casts a shadow | 10 of 800 pixels, no fog test | depends on detail and fog |
| Terrain threshold, high / normal | 20 / 6 | 30 / 8 |
| Terrain chunk build radius | 2048 | 4096 |
| Largest valid coordinate in a cell | 512 | 1024 |
| Space map width | constant 16384 | read from the template |
| Boundary of the ship flight model | 192 | 32 |
| Longest step of a lightning bolt | 0.2 s | 0.03 s |
| Music split time | 10 s | 20 s |
| Turn animation blend | 0.3 s | 0.01 s |
| Opacity of an out-of-range menu entry | 0.5 | 0.95 |

## Quest and light data

- `PlayerQuestData` has no "reward received" value, in memory or on the wire.
- A light in a client data file has one time-of-day flag. The later source packs a second flag in the same number.
- A space terrain template has no information chunk, and a distant object has no "infinite distance" byte.
- `CuiModifierManager::update` 0x00943300 treats no duration as endless.

## Edits made after release

The reference source also carries edits that no released client has. Their comments give them away: dates, mentions
of 64-bit builds, ultrawide screens, missing windows or old crashes. Each was compared with the original, and these
are not in it:

- text filter 0x011CD350: no bounds checks and no limit on the number of passes;
- `FloorMesh::pathWalkCircleGetIds`: no exception for a contact at a door seam;
- `UICanvas::BltFrom` 0x010F0C30, `BltFromNoScaleOrRotate` 0x010F1B00 and `Clip` 0x010F1770: translation only, no
  rotated clipping;
- pixel shader programs: the source text chunk is skipped, and the object is 0x1C bytes;
- `fetch` on vertex and pixel shaders, 0x00762AD0 and 0x00763B40: one increment, without the lock;
- loading screen, character customisation, command window: direct calls without null tests;
- memory manager: one allocator, with no second path.

`clearAllLoadingChecks` does have its null tests in the original, so such a test is not proof of a later edit.
