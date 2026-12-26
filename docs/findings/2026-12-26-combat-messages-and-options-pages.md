# Combat messages, options pages and twelve class sizes

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

## Observed in the target

| What | Where | Pre-CU |
|---|---|---|
| `MessageQueueCombatSpam` | constructors 0x00AEED90, 0x00AEEF00, copy 0x00AEF030; archive 0x00B1B720, 0x00B1B970 | 0x58 bytes; the copy constructor does not copy the float value |
| `MessageQueueCombatAction` | archive functions | 0x38 bytes, one defender 0x18 bytes |
| `MessageQueueShowFlyText` | constructor | 0x40 bytes |
| `MessageQueueShowCombatText` | no string, no installer | does not exist; removed here |
| `ClientCombatActionInfo` | constructor 0x0069E9A0 | 0x28 bytes |
| `ClientObject::addFlyText` | 0x005573C0 | seven arguments |
| `CuiCombatManager` | 0x008C7340 to 0x008C9910 | target cycling takes two functions and always starts from the look-at target; no damage snare |
| `TangibleObject` 0x0063FD50 | sets one defender in single player | name `setCombatTarget` is inferred |
| `WaypointDataBase` | 0x011D0B80 | 0x38 bytes, no vtable |
| `LightsaberAppearance` | 0x0064EFD0 | 0x2E8 bytes |
| `SwgCuiLoadingGround` | 0x00BA8180 | 0xE0 bytes |
| `SwgCuiInventoryEquipment` | 0x00E88A40 | 0xA8 bytes |
| `SwgCuiHudSpace` | 0x00BD1720 | 0x214 bytes |
| `SwgCuiAuctionPaneTableModel` | 0x010DE470 | 0x54 bytes, no tooltip override |
| `SwgCuiOptChatColors` | 0x00EA5E00 | 0xCC bytes |
| Water height functions | 0x00845000 to 0x00845060 | three small `WaterManager` functions used by `GroundScene::processEvent` 0x0051AF10 |

The options pages register fewer controls than later versions. Each page was rebuilt from the
list of registrations in its original constructor.

## Result

Checks of the new build against the previous one, functions that fail:

| Check | Before | After |
|---|---|---|
| Member offsets | 190 | 174 |
| Virtual slots | 23 | 21 |
| Stack clean-up | 52 | 50 |
| Calls | 603 | 601 |
| Call shape | 762 | 756 |
| Any of these | 1,549 | 1,527 |

708 classes now have the original size (696 before), 51 do not and 24 are unclear.
This build has not been run in the client yet. The live list is unchanged at 10,579 functions.

## Lost shading on characters: the cause

Hooking 0x00809A40, `SoftwareBlendSkeletalShaderPrimitive::fillVertexBuffer`, alone is enough to
halve the fine detail of the character picture (0.52 against 1.0 for the original). Our class is
0x94 bytes, the original 0x88: the source carries a later path that skins on the graphics card.
The fix is written and goes into the next build. It is not confirmed until that build is tested.

## Configuration defaults

`tools/python/config_default_check.py` compares each key and default value the original reads
with ours. It is slow, and its first full run has not finished.
