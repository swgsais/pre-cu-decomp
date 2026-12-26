# Constants the hook DLL never initialised

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

## Symptom

With 15,490 rebuilt functions live, the client reached character creation and passed the picture
score, but the figure had no hair. A bisect over the accepted functions named one:
`CuiCharacterHairManager::loadHairStyles` (0x013A5EE0). Its source agrees with the original.

## Cause (observed)

The DLL has its own entry point and does not run C++ static initialisers, on purpose: thousands of
them must not run inside the original process. `hook_const_list.py` nevertheless treated a constant
as safe to read when its initialiser uses literals only, as if that initialiser had run. Read from
the running client, `s_defaultHairstyles` was three zero words, so the function opened an empty
file name.

- 2,304 listed constants had an initialiser that never ran and were not bound to the original's
  copy. 706 hookable functions read at least one of them.
- **61 of those functions were in the live list published before this change.** They read empty texts,
  empty string ids or zero ids. The login test did not show it, because it does not reach them.
- The tool also had a naming gap. The initialiser of a namespace-scope constant is
  `??__Ename@Namespace@@YAXXZ`, without the type; only the form for class statics was recognised, so
  what the namespace-scope initialisers refer to had not been checked.

## Fix

- `hook_const_list.py` recognises both forms. 3,343 of 3,381 constants are still listed; 38 are not,
  mostly those built from another constant.
- `hook_init_list.py` (new) lists the initialisers of listed constants that are not bound.
- The loader reads that list (`SWGRECOMP_INIT`) and runs it when the original's start-up code calls
  `WinMain` (call at 0x0131DD55). The original's heap and own initialisers are ready by then.

## Result

26,715 initialisers run (header constants have one copy per source file). With the same 15,490
functions, including `loadHairStyles`, three runs of three pass and the hair is present; before the
fix it was missing in three of three. One of the 61, 0x00A84620, reads
`s_alias_cmd_slash`, which is built from another constant and is still empty; it was taken off the
list again. The live list is now 15,489 functions.

## Limits

- A rebuilt function that runs during the original's own static initialisation, before `WinMain`,
  still sees empty constants.
- The test covers start-up, login and character creation only. The other 60 functions are corrected by
  construction; most of them have not been exercised.
