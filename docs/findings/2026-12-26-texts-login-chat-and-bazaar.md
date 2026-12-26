# Texts of every function, login, chat, bazaar and data tables

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

## A new check: text literals per function

`tools/python/hook_text_check.py` lists the text literals each compiled function refers to and
compares them with the literals the original function refers to. A function that uses a text the
original executable does not contain at all is reported as `shifted`: that text came from a later
version of the source. The first run found 573 such functions among 30,200. After this round 271
are left.

One shared template header accounted for about 184 of the first 573, so the number of separate
causes is much smaller than the number of functions.

## Observed in the target

| What | Pre-CU |
|---|---|
| Login, character list, cluster list | no pre-login character name checks, no launcher additions |
| Chat window, tabs, chat rooms | no city or Galactic Civil War channels (some later-era chat room code is still to be removed) |
| Bazaar | the auction classes are smaller; several search and vendor fields are later-era |
| Ground radar, planet map, group window | original members and message handlers only |
| `DataTable` cells | each cell type has its own block allocator |
| Scene loading in `GroundScene` and `Game` | original order of steps, without the later-era additions around it |
| `GroundCombatActionManager`, `ReticleManager`, `ReticleObject`, `SwgCuiOptKeymap` | no counterpart in the target; removed |

## Rows matched mechanically

About 1,500 registry rows were `named` with a source file but had never been compared. Each was
compared with its compiled body: calls, call shape, texts, member offsets, constants and stack
clean-up. Rows that agree are now `reconstructed`. 557 rows disagree and stay `named`.

This check compares structure. It does not prove that two functions behave the same.

## Result

Checks of the new build against the previous one, functions that fail:

| Check | Before | After |
|---|---|---|
| Member offsets | 161 | 135 |
| Virtual slots | 21 | 22 |
| Stack clean-up | 41 | 40 |
| Calls | 586 | 783 |
| Call shape | 801 | 744 |
| Texts from later versions | 573 | 271 |

Class sizes that match: 742 (723 before).

The rise in "calls" comes mostly from the rows that were compared for the first time. The largest
group is the deleting destructors of `MessageDispatch::Transceiver`, where the original has
`removeReceiver` inlined and ours calls a copy that has no paired original. These functions are
not switched on.

## Not tested yet

This build has passed the static checks only. The client run on it is still to come, and the live
list is unchanged at 12,992 functions.
