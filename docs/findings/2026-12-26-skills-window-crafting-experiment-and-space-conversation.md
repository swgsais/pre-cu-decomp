# Skills window, experience monitor, crafting experiment and space conversation

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

Addresses and sizes below are observed in that file. Names marked `name-descriptive` in the registry are ours.

## Windows rewritten from the original

The inherited source has later versions of these windows. Each was rewritten from the original functions.
A build confirmed that every class now has the original's size.

| Class | Size |
|---|---|
| `SwgCuiSkills2` | 0x98 |
| `SwgCuiSkills2MyStats` | 0xA0 |
| `SwgCuiSkills2Profession` | 0xF4 |
| `SwgCuiSkills2ProfessionGraph` | 0x274 |
| `SwgCuiSkills2ProfessionList` | 0xA0 |
| `SwgCuiExpMonitor` | 0xA8 |
| `SwgCuiCraftExperiment` | 0xE4 |
| `SwgCuiSpaceConversation` | 0xA8 |
| `SwgCuiSpaceMissileCount` | 0x9C |

- The skills window is one window with five parts. The profession roadmap window of the inherited source
  has no counterpart in the original and was removed. Three functions the registry had given to the
  roadmap belong to the skills window: the class of `this` shows it.
- `CreatureObject::getMaxSkillPoints` (0x00432310) returns 250; `getSkillPointsSpent` is at 0x004322D0.
- The crafting experiment message has no core level field in this version.

## Deleting destructors

193 deleting destructors that were only named are now part of the build. The compiler writes them, so a
class that compiles brings its deleting destructor with it.

## Source files the build left out

The list of files to compile is made from the registry's unit column. Nested classes that live in a file of
their own (`SwgCuiChatWindow_Tab.cpp`, `ClientProceduralTerrainAppearance_LevelOfDetail.cpp` and others)
were registered under the parent file, so 47 files with 431 rebuilt functions were never compiled. They
join the build in the next round.

## Check results, round 17 to round 18 (functions that fail)

| Check | Before | After |
|---|---|---|
| member offsets | 134 | 133 |
| virtual slots | 22 | 21 |
| stack bytes at return | 37 | 36 |
| called functions | 745 | 741 |
| code shape | 766 | 768 |
| texts used | 168 | 160 |

Class sizes: 754 equal, 16 larger, 10 smaller, 25 unclear (before: 745, 21, 13, 25).
