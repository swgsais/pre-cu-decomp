# Window messages, player state and a check on shared variables

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

Addresses and sizes below are observed in that file. Names marked `name-descriptive` in the registry are ours.

## Windows listening to the wrong events

The type names of templated message connections give a full list of which window listens to which event. Comparing
that list between the original and the rebuilt DLL found nine connections of the original that were missing:

- the command browser listens to the player's command list (three messages);
- the ship view listens to group changes (four messages), which enables its group button;
- the damage manager has a listener for creature and tangible damage (0x00956810, 0x00956830), which feeds the
  numbers above heads.

All nine exist now. The rebuilt DLL still has 15 connections the original does not have; they belong to later-era
player, guild and chat messages.

## Weapon accuracy by distance

`WeaponObject` is 0x3E0 bytes with five plain fields at 0x3C8 to 0x3D8. They are filled by a message the rebuilt
source ignored (`MessageQueueWeaponRanges`, 0x00B11B30 pack, 0x00B11BB0 unpack). The reticle computes accuracy by
distance from them (0x00709DC0).

## Check on shared variables

`tools/python/hook_global_check.py` compares, for each hooked function, the global variables it refers to in both
programs, for variables with a known address. Of 28,320 functions, 26,626 agree, 1,664 use a variable the original
function does not refer to directly (often inlining), and 26 lack one.

The check exposed a wrong binding: `QuestManagerNamespace::s_questsByCrc` was placed at 0x01908090, which is the
empty string every default text points to. The correct addresses are 0x01998E08 (by crc) and 0x01998DFC (by name).
No in-game run had shown this. `hook_global_map.py` now rejects that address for any variable.

## Known gaps

- `ShipObjectEffects` is 0x4C bytes in the original and 0x40 in ours: the whole-ship target appearance (0x006EEEB0)
  and the component target appearance (0x006EE8B0) are not rebuilt yet.
- The in-game run reaches character creation. It does not exercise ship windows, combat, damage numbers or quests.
