# UI name constants, value-equal constants and two call checks

Date: 2026-12-26. Target: SwgClient_r 0.0.119.798 (SHA-256 in `config/target.lock.json`).

## Problem

After the UI pools were rebuilt, 3,752 paired functions still could not be hooked because they
touch data of our library. Two groups stood out: 775 `UILowerString` constants (the property and
method names of the UI classes) and thousands of small constants that every source file has a
copy of. A separate problem showed in the login gate: a function passed every static check and
still crashed, because it ran a function of ours that has no original.

## Observed in the target

### UILowerString is one 4-byte value

| evidence | address |
|---|---|
| copy constructor copies one dword | 0x009D7AA0 |
| constructor from `char const *`: stores 0, calls `updateHash` | 0x00CA6810 |
| constructor from `std::string`: stores 0, calls `updateHash` with the text pointer | 0x010EDD00 |
| `updateHash`: stores the case-insensitive CRC, adds the text to the map when missing | 0x010E51A0 |
| `set`: tail-jumps to `updateHash` | 0x010E5350 |
| `get`: looks the value up in the map, returns the empty string when it is 0 or missing | 0x010E5360 |
| creates the map when the pointer is null, 0x2001 buckets | 0x010E4F90 |
| deletes the map, sets a flag byte at 0x01996DCC that nothing reads | 0x010E5080 |
| `_Rb_tree<UILowerString>::find` orders keys with `_stricmp(get(), get())` | 0x01029AF0 |
| the property names of `UIWidget` sit 4 bytes apart | 0x01997840, 0x01997844, 0x01997848 |

Data: map pointer 0x01996DC8, empty string 0x01996DB8, `UILowerString::null` 0x01996DC4.

The map is a `hash_map<unsigned, std::string>` of 0x14 bytes. `SetupClientGame::install`
(0x004297C0) calls 0x010E4F90 and `SetupClientGame::remove` jumps to 0x010E5080. `updateHash`
also calls 0x010E4F90 when the pointer is null, which is what makes constants that are built
before set-up work.

The later seed source kept two values per name (a "quick" hash of the first four letters for
ordering, and the CRC), 8 bytes, and created the map from a counter object in every source file.
None of that is in the target.

### The initialiser of a name constant

Every `UILowerString` constant of the original has this initialiser:

```
push <text>
mov  ecx, <constant>
mov  dword ptr [<constant>], 0
call UILowerString::updateHash
ret
```

952 such bodies exist, for 753 different texts (the same text is used by several classes:
`Style`, `Margin`, ...). `updateHash` has 1,105 call sites in all.

### Range constants

| constant | address | initialiser | value |
|---|---|---|---|
| `Range::empty` | 0x019BB4E8 | 0x013E87D0 | (REAL_MAX, -REAL_MAX) |
| `Range::inf` | 0x019BB4E0 | 0x013E8800 | (-REAL_MAX, REAL_MAX) |
| `Range::plusInf` | 0x019BB4D8 | 0x013E8830 | (0, REAL_MAX) |
| `Range::negInf` | 0x019BB4D0 | 0x013E8860 | (-REAL_MAX, 0) |
| `Range::unit` | 0x019BB4C8 | 0x013E8890 | (0, 1) |

`Range::enclose` (0x013E8910) returns the first one, which confirms which is which.

### CreatureObject::checkWearing (0x00437450, `ret 0xC`)

- returns at once when the alternate shared template pointer (+0x9A0) is set;
- gender must be 0 or 1;
- the species switch (table at 0x00437764) takes species 0, 1, 2, 3, 5, 6, 7, 33 and 49. Species
  4 (wookiee) and all others do nothing;
- the template name must contain `player`. There is no test for `hologram`;
- it walks the slot names and stops at the first slot that holds an object. It does not ask the
  appearance whether that object is worn, and there is no appearance inventory;
- nothing in a slot and no underwear object yet: create it, mount the owner's customisation data
  under `/shared_owner/`, pick the appearance, `SkeletalAppearance2::wear`;
- something in a slot and an underwear object exists: `stopWearing`, delete it, clear the pointer.

## Change

- `UILowerString` has one member, `m_hash`. `install` and `remove` are the two map functions (the
  names are ours). The per-file counter object is gone.
- `tools/python/hook_init_map.py` pairs our name constants with the original's by the text their
  initialiser hashes and writes `data/recomp/init_map.tsv`. Because the value of a name is
  nothing but the CRC of its text, two constants with the same text hold the same value. So a
  constant that the vote map already places on an address with the same text keeps it (261), and
  the rest are paired one to one in address order (513). Which of several same-text constants a
  symbol gets is an inference; the value it reads is not.
- 32 of our name constants have no constant with that text in the original. They belong to the
  later client: `UIText::PropertyName::DropShadow` and `DropShadowAutoDetect`,
  `UIWidget::PropertyName::Scale`, `ShrinkWrap`, `PalShade`, `ResizeInset`, `LockDiagonal`,
  `AutoRegister`, `AcceptsMoveFromChildren`, `ForwardMoveToParent`, the five
  `UIWidget::CategoryName` constants, `UIButton::PropertyName::RenderIconBehind`,
  `UIList::PropertyName::SelectionAllowedDragSelection`, `SelectionAllowedKeySelection` and
  `SelectionClickToggleMode`, `UITable::PropertyName::DrawGridLines`, `LogicalRowIndex` and
  `DoubleClickOkayButton`, `UIPie::PropertyName::PieAngleClipFinish`, `PieUseTextureOnce` and
  `SquaredOff`, `UIPage::PropertyName::ParentSize`, `UIPage::MethodName::Wrap`,
  `UIColorEffector::PropertyName::ForceColor` and `Icon`, `UITabbedPane::PropertyName::TabObject`,
  `UIVolumePage::PropertyName::DoNotOverrideMaximumSize`. A function that uses one of them is a
  later-era function or has a later-era branch.
- The five `Range` constants are in `data/recomp/global_manual.tsv`.
- `CreatureObject::checkWearing` is rewritten to the list above.

## Value-equal constants

`const StringId abort("ui", "abort")` in a header gives every source file that includes it a copy
of its own, filled in at start-up, in the original as well. Such an object sits in writable
memory, so the safety pass counted every function that reads one as touching our own data. But a
hooked function that reads our copy sees the same value the original function reads in its copy.

`tools/python/hook_const_list.py` lists the constants for which that holds:

- the decorated name says const and the type is on a short list: `std::string`,
  `Unicode::String`, `StringId`, `UILowerString`, `Vector`, a few plain structs, numbers, enums;
- the dynamic initialiser, when there is one, refers only to the constant, literals and a list of
  constructors and helpers that depend on their arguments alone.

3,467 symbols have such a type (26,874 copies), 3,363 are listed. With them 524 more functions
count as safe, 413 of them paired. This is inferred, not observed: it rests on our class layout
and constructor being right, which the field check and the login gate test.

## Two checks on what a hook calls

**Unpaired callees** (`tools/python/hook_callee_check.py`). A hooked function runs as our code on
the original's objects. Each function it calls is either paired with an original, and then the
loader hands the call over or the callee has checks of its own, or it is not, and then it was
compared with nothing. The check walks the calls of every hook through unpaired functions and
fails the hook when it reaches an unpaired thiscall member that is not a constructor or
destructor. Proven on the login gate: `CreatureObject::addedToContainer` passed the field, slot,
return, trap and register checks and crashed inside the unpaired
`SkeletalAppearance2::isWearing`, which reads a list the Pre-CU class lays out differently. 662
of 19,794 hooks fail it. 159 of them were already live and stay live: they passed the gate, and
they are the review list.

**Call shape** (`tools/python/hook_shape_check.py`). For every pair it compares the direct calls
of the original with the paired callees of our copy, leaving out library templates and the C
runtime. A difference is excused when inlining explains it (the callee is at most 48 bytes, or the
other side calls something the callee calls). A pair fails with two or more unexplained
differences that make up at least half of the callees. 783 of 27,717 pairs fail. This is a
heuristic: 77 live hooks fail it and pass the gate, and of 16 hooks the gate parked it fails one.
It is used to hold candidates back for a later wave of their own, not to park anything.

## Two faults in the round

- The hook table was generated with the list of bound data from before the build. After a change
  that moves data symbols (here: every `UILowerString` constant shrank from 8 to 4 bytes) the
  list computed from the old map dropped 795 symbols as overlapping, and the table was made with
  that. The round now recomputes the list after each build and goes round again when it changed.
- The group tester ran a group again whose result was already known: when a group fails and its
  first half passes, the second half holds the culprit. About half of all runs were of that kind.

## Calls that go nowhere

`ClientDataFile::install` (0x006033C0) passed every check and crashed in the gate. Its copy calls
`ClientDataTemplateList::assignBinding`, which takes a function pointer. The library does not
define it, so the hook generator has to give it a stub that jumps to the original. The generator
reads the names of such symbols from the linker log, and its pattern stopped at the first space
inside the decorated name: for a name with a function-pointer parameter it captured `__cdecl*`.
The symbol got no stub, the DLL links with `/FORCE:UNRESOLVED`, and the call had no target. Four
symbols were affected (this one and three `GroundCombatActionManager::register...Callback`).

The pattern now takes the decorated name from inside the parentheses of the linker message. The
trap check (`tools/python/hook_trap_check.py`) reports, per hook, any direct call or jump whose
target lies outside the DLL image, which is what an unresolved symbol looks like after linking.
Bare C names (import thunks, GUIDs, C library functions) are still left out on purpose.

## Overloads matched by what they refer to

`tools/python/hook_overload_match.py` pairs overloaded functions that argument bytes cannot tell
apart (1,386 name groups were open). For each unpaired original and each unpaired library symbol
of one name group it collects what the body refers to: paired callees, bound data and string
literals. A pair is accepted when the two share at least 2 references, the similarity is at least
0.5 and it beats the next candidate by 0.2; the last row and symbol of a group pair by
elimination when their similarity is at least 0.3. A first run gave 519 pairs (349 by references,
170 by elimination). The rows are inferred. They are read after every other pair source, so they
never replace a row, and each still has to pass the checks and the gate.

## Argument bytes of cdecl pairs

`TextureRendererTemplate::fetchCompatibleTexture` (0x00869CD0) also passed every check and crashed
in the gate. Observed: the original pushes seven arguments for `TextureList::fetch` 0x007650E0 and
cleans `0x1C` bytes; 0x007650E0 reads `[ebp+0x20]`. Our `fetch` took six. One call-site vote had
paired the two because the registry gave both the same name. `ret N` says nothing for a cdecl
function, so the return check could not see it.

`tools/python/hook_cdecl_check.py` compares, for every cdecl pair, the argument bytes of our
signature with what the original shows: the smallest `add esp, N` that directly follows a call to
it, and, for a function with a standard frame, whether it reads `[ebp+8+signature bytes]` or
beyond. Fewer bytes cleaned than the signature takes, or a read beyond the signature, is a wrong
pair. More bytes cleaned alone is not (two clean-ups can be folded into one). 37 of 2,351 checked
pairs fail and go on the bad-pair list. One was live: `SwgCuiStatusFactory::createStatusPage`
(0x00EF4A60), which the original calls with two arguments and ours declared with three.

## Texture is smaller in the Pre-CU client

Observed (addresses are of `Texture` members unless named otherwise):

| What | Where | Pre-CU |
|---|---|---|
| Object size | `TextureList::fetch` 0x007650E0, `push 0x30` before `operator new` | 0x30 bytes (ours was 0x38) |
| Flag bytes | all four constructors | three, at +0x14, +0x15, +0x16 |
| +0x16 | `Graphics::setMouseCursor`, 0x00755A20 writes 1 | the cursor flag |
| Width, height, mipmap count | constructors, `load` 0x00769170 | +0x18, +0x1C, +0x20 (no depth) |
| Graphics data, colour count, colour | `getRepresentativeColor` 0x00769680 | +0x24, +0x28, +0x2C |
| Cube flag | `load`, 0x007691ED | set when the second caps word of the DDS header is not 0 |
| Lock record | built on the stack in 0x00768D60 and `loadSurface` 0x00768FE0 | 0x2C bytes: format, face, level, x, y, width, height, discard (+0x1C), read-only (+0x1D), pitch (+0x20), pixels (+0x24), one more word |
| Graphics data table | `getNativeFormat` 0x00769720, `lock` 0x007696C0, `unlock` 0x00769700 | destructor, getNativeFormat (+4), lock (+8), unlock (+0xC); no copy slot |
| Constructor from pixels | 0x00768D60, `ret 0x18` | (pixels, format, width, height, formats, count) |
| Constructor for a blank texture | 0x00768EB0, `ret 0x1C` | (render target, cube, width, height, mipmaps, formats, count) |
| `loadSurface` | 0x00768FE0 | two dimensions; every level locked with discard set |

The pitch and pixel pointer of the lock record are filled in by the original graphics libraries,
so every rebuilt function that locks a texture read them from the wrong place before this change.
The parameter names of the two constructors are inferred from where the values are stored.

Changed: `Texture.h`, `Texture.cpp` (layout, both constructors, `loadSurface`, `load` without
volume textures and without the later whole-file buffering, no `copyPixels`; `copyFrom` kept as
an empty function because one later-era caller remains), `TextureList` (`fetch` with the two
flags) and the nine callers.

## Result

Round of 2026-12-26 after all of the above (compiles; counts from the round log):

| | Before | After |
|---|---|---|
| Hook table | 19,853 | 21,190 |
| Blocked because they touch our own data | 3,752 | 2,951 |
| Overloads that cannot be told apart | 1,676 | 1,136 |
| Bound data symbols | 4,659 | 5,413 |
| Bad pairs | 109 | 148 |
| Candidates that pass every static check | 12,818 | 13,178 |
| Held back by a check | 713 | 1,690 |

Gate: the new build passes with the live list (figure difference 1.3) and, twice, with the 1,275
functions of the sixth wave that are still candidates (3.7 and 1.7). 7,547 functions are live.
The sixth wave rejected six functions. Two are explained above. The other four are in the
texture renderer (0x008707E0, 0x00872450, 0x00872FA0, 0x008730B0); the wave ran on the build
before the texture change, so they are not parked and go into the next wave again.
