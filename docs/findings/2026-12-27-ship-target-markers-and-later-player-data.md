# Ship target markers, player data and staff commands

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

Addresses and sizes below are observed in that file. Names marked `name-descriptive` in the registry are ours.

## Ship target markers

`ShipObjectEffects` is 0x4C bytes. The rebuilt class had 0x40, because two features were missing:

- the marker around the whole target ship (0x006EEEB0);
- the marker on one targeted component (0x006EE8B0), kept in a list of watched objects at +0x1C, with the component
  slot at +0x24 (0x70 means none).

Both are rebuilt, and the class size, the calls and the member offsets of the two functions agree with the original.
Mistakes in the original code are kept and marked in comments. This closes the gap listed in the round 22 page.

## Player data and staff commands

- `PlayerObject` no longer carries later-era callbacks, messages and members.
- Staff commands and the staff parts of the biography window test the configuration switch
  `ConfigClientGame::getCSR()`. Later source tests a flag of the player instead.

## Smaller corrections

- The global water surface, the radar, the radial menu and the quest journal list no longer use later-era settings.
- The credit transfer window reads its text boxes as local text.
- Table double-click no longer looks for a default button, and the later-era hot key hook of the window code is gone.
- Turret aiming no longer takes the muzzle position into account.

## Checks

- Static checks: field order 132 failing (136 before), virtual slots 21, calls 738, call shape 792. The only new
  entry, 0x006600E0 `PlayerObject::endBaselines`, comes from a call our compiler inlines. It is parked for now.
- Shared variables: 28,312 functions checked, 26,656 agree, 24 lack a variable.
- 1,114 more functions passed the in-game run and are live. The run reaches character creation; it does not exercise
  ships, turrets, quests or staff commands.
