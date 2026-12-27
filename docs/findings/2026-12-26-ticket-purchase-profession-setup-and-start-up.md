# Ticket purchase, profession set-up, commands and start-up code

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

Addresses and sizes below are observed in that file. Names marked `name-descriptive` in the registry are ours.

## Class sizes confirmed by the build

| Class | Size |
|---|---|
| `SwgCuiTicketPurchase` | 0x120 |
| `SwgCuiAvatarSetupProf` | 0xCC |
| `MeshConstructionHelper` | 0x38 |
| `PerformanceTimer` | 0x10 |

`SwgCuiSpaceGroupLaunch` keeps its size of 0xBC after the later additions were removed.

## Commands

A `Command` record is 0x88 bytes. The last fields are `maxRangeToTargetSquared` (0x78), `godLevel` (0x7C),
`displayGroup` (0x80) and `addToCombatQueue` (0x84). The later fields of the inherited source have no place
in the original record and were removed, with the table columns that filled them.

## Later systems removed

These units have no counterpart in the original and nothing in the build uses them any more:
`PostProcessingEffectsManager`, `PushCreatureAction`, `PushCreatureActionTemplate`, `RoleIconManager`,
`ClientBuffBuilderManager` and `SwgCuiG15Lcd`. The original bloom effect owns its own buffers
(0x01918574 to 0x01918584) instead of sharing them with a post-processing manager.

## Results

Static checks after the build, compared with the previous round:

| Check | Before | After |
|---|---|---|
| Members at the wrong offset | 133 | 135 |
| Virtual slots | 23 | 22 |
| Stack clean-up | 33 | 31 |
| Different callee | 725 | 733 |
| Different shape | 791 | 794 |
| Different text | 73 | 20 |
| Class sizes that match | 772 | 777 |

The small rises come from functions that are checked for the first time or whose compiler inlining differs.
They are not all reviewed. The `CuiLayer::TextureCanvas` constructor and destructor are known to be wrong:
our class is 4 bytes too large.
