# Quest journal, planet map, quest data and stat migration

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

Addresses and sizes below are observed in that file. Names marked `name-descriptive` in the registry are ours.

## Classes that now have the original's size

A full build confirmed the sizes on the right.

| Class | Size |
|---|---|
| `QuestTask` | 0xA0 |
| `SwgCuiQuestJournal` | 0xB0 |
| `SwgCuiPlanetMap` (unchanged size, new body) | 0x148 |
| `SwgCuiStatMigration` | 0xE0 |
| `SwgCuiAttributeModifiers` | 0xA4 |
| `SwgCuiCombatQueue` | 0xE0 |
| `SwgCuiHolocron` | 0x150 |
| `SwgCuiAvatarSummary` | 0xC4 |
| `SwgCuiCharacterSheet` | 0x130 |
| `SwgCuiService::HowToSearch` | 0xA0 |
| `SwgCuiTicketSubmission` | 0xA8 |
| `SwgCuiTicketSubmission::Instructions` | 0x98 |
| `SwgCuiTicketSubmission::NewTicket` | 0xA8 |
| `CuiCreatureAttributeTable` | 0x98 |

## What differs from the inherited source

- `QuestManager` loads the whole quest list when it is installed. The inherited source loads a quest the
  first time somebody asks for it. The original keeps the quests in two maps, by CRC (0x01998E08) and by
  name (0x01998DFC).
- `QuestJournalManager` keeps its own tables of timers, counters, tasks and quests (0x0190CD04 to
  0x0190CD34) and reads its columns by name from one data table.
- The saddle tables belong to the client library (`SaddleManager`, 0x0191853C to 0x01918558). The shared
  saddle manager of the inherited source has no counterpart and was removed.
- The quest acceptance window, the appearance tab and the quest task location message have no counterpart
  and were removed.
- `%+d%` in the target list window ends in a lone percent sign. The original's `snprintf` accepts it and a
  current C runtime stops the process, so our build uses the original's `snprintf`.

## Source files the build left out

47 source files with 431 rebuilt functions are now compiled (see the previous page for the cause).

## Check results, round 18 to round 19 (functions that fail)

More functions are checked than before, because of the 47 files.

| Check | Before | After |
|---|---|---|
| member offsets | 133 | 133 |
| virtual slots | 21 | 23 |
| stack bytes at return | 36 | 33 |
| called functions | 741 | 725 |
| code shape | 768 | 791 |
| argument clean-up | 11 | 6 |
| reads beyond the class | 72 | 62 |
| calls that reach a missing symbol | 101 | 84 |
| texts used | 160 | 73 |

Class sizes: 772 equal, 12 larger, 4 smaller, 25 unclear (before: 754, 16, 10, 25).

## In the running client

17,597 functions are on the live list (16,205 before). Two of two login runs with the new build reached the
character screen, and the picture matched the control picture.
