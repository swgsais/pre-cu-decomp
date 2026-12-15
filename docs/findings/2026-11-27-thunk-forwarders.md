# Thunk forwarders

Date: 2026-11-27

When a function's whole body is one tail call, the compiler emits it as a
single `jmp target`. Examples are `NetworkScene::quit` (`jmp Scene::quit`) and
`ClientTextManager::saveUserSettings` (`jmp save`). Ghidra marks these as
thunks, and the review packets skip thunks, so 708 of the 2,422 thunks had no
name.

`tools/python/thunk_names.py` names an unnamed local thunk (`E9 rel32`) when
its target already has an original name and all of these hold:

- exactly one lineage definition has a body that is a single call to that
  name;
- that definition is in the lineage file of the thunk's nearest originally
  named neighbour before or after it;
- that definition is not yet in the registry, and was not rejected at this
  address.

Confidence is `strong` when the file is the same on both sides, otherwise
`tentative`. A definition that would name two thunks names neither.

**Validation.** On the 28 already-named local thunks whose target is named,
the rule predicted 25, all correct, and made no prediction for 3.

**Result.** 72 thunks named. Of the 708 unnamed thunks, the rest are:

| Reason not named | Thunks |
|---|---|
| Import thunks (`FF 25`), not local jumps | 366 |
| Target unnamed | 94 |
| No forwarder definition | 170 |
| Ambiguous | 6 |

Examples: `Game::getConstPlayer`,
`CreatureObject::getMountedCreature`,
`CommandCppFuncsNamespace::commandFuncMailSave`,
`ClientTextManager::saveUserSettings`.
