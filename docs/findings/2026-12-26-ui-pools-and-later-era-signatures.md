# UI memory pools and three later-era signatures

Date: 2026-12-26. Target: SwgClient_r 0.0.119.798 (SHA-256 in `config/target.lock.json`).

## Problem

The largest groups of paired functions that could not be hooked each waited on one piece of
later-era source:

| waiting functions | cause |
|---|---|
| 331 | `UIBaseObject::ms_memoryBlockManager`, one shared pool object for every UI object |
| 315 | `StringId::localize` with a `forceEnglish` argument |
| 304 | `CuiMediator::getCodeDataObject` routed through overloads that take a root page |
| 249 | `GameNetworkMessage` constructor: two tables with no known address, two unpaired constructors |
| 217 | `StrictDataFatal`, a switch the target does not have |
| 141 | `Unicode::emptyString` with no known address |

## Observed in the target

**UI pools.** 13 classes have a pool of their own, held by pointer. All other UI classes use the
global `operator new` (0x00AC15C0) and `operator delete` (0x00AC1640).

The manager is 0x24 bytes: name copy +0, block list +4, free list +8, element size +0xC (rounded
up to 4), elements per block +0x10, minimum blocks +0x14, maximum blocks +0x18, block count
+0x1C, element count +0x20. A block is 12 bytes: next, memory, a counter used only while
releasing blocks.

| function | address |
|---|---|
| `install(bool)` (stores a byte at 0x01998528) | 0x011603F0 |
| constructor `(name, elementSize, elementsPerBlock, minBlocks, maxBlocks)` | 0x01160410 |
| destructor (does nothing while elements are in use) | 0x011604A0 |
| `allocate` (does not read its argument) | 0x011604F0 |
| `free` | 0x01160520 |
| find the block of a pointer | 0x01160540 |
| push to the free list | 0x01160590 |
| allocate a block | 0x011605A0 |
| release blocks that are entirely free (no caller) | 0x01160600 |
| is full | 0x011606E0 |
| element count (4 bytes of code, no registry row) | 0x01160700 |

| class | pointer | install | element size | per block | min blocks |
|---|---|---|---|---|---|
| ExpressionTree | 0x019976EC | 0x010F7050 | 0x18 | 512 | 8 |
| UIText | 0x01997A44 | 0x0110E2D0 | 0x1B0 | 128 | 8 |
| UIButton | 0x01997B44 | 0x01114310 | 0x158 | 128 | 8 |
| UIImageStyle | 0x01997C0C | 0x0111A5B0 | 0x30 | 512 | 8 |
| UIRectangleStyle | 0x01997DA0 | 0x01125250 | 0x5C | 512 | 8 |
| UIWidgetRectangleStyles | 0x01997DC4 | 0x01127580 | 0x24 | 512 | 12 |
| UIDataSource | 0x01997EF0 | 0x01131550 | 0x38 | 128 | 8 |
| UIData | 0x01997F14 | 0x01133050 | 0x38 | 512 | 8 |
| UIPacking::LocationInfo | 0x019984FC | 0x0115CDF0 | 0x18 | 512 | 16 |
| UIPacking::SizeInfo | 0x019984F8 | 0x0115CEE0 | 0x10 | 512 | 16 |
| UIImageFragment | 0x019986CC | 0x01168460 | 0x44 | 512 | 8 |
| UIImageFrame | 0x019986E8 | 0x01168FB0 | 0x4C | 512 | 8 |
| UIWidgetBoundaries | 0x019986EC | 0x01169910 | 0x10 | 512 | 4 |

Maximum blocks is 0 (no limit) for all. After each install follow `remove`, `operator new`,
placement `operator new` and `operator delete` as functions of their own.

`SetupUi::install` (0x011003B0) calls the manager's install and then the 13 installs in this
order: UIWidgetRectangleStyles, UIWidgetBoundaries, LocationInfo, SizeInfo, UIData, UIDataSource,
UIImageStyle, UIImageFrame, UIImageFragment, UIRectangleStyle, UIButton, UIText, ExpressionTree.
`SetupUi::remove` (0x01100430) removes ExpressionTree first and then the others in install order.

**UIText is 0x1B0 bytes.** The constructor (0x0110ED20) builds a wide string at 0x1A0, and
`SetSelected`, `ProcessMessage` and `SyncRenderDataToLocalText` use 0x1A0 and 0x1AC. These are
the input-method composition string and its attribute pointer. The constructor does not store to
0x1AC.

**StringId::localize** has no `forceEnglish` argument: 0x0118C3F0 `bool (String &)` ret 4,
0x0118C410 `String ()` ret 4, 0x0118C5A0 `bool (String &, const NarrowString &)` ret 8,
0x0118C5E0 `String (const NarrowString &)` ret 8. The two `bool` forms pass 0 as the third
argument of `LocalizationManager::getLocalizedStringValue` (0x0118E4D0).

**CuiMediator::getCodeDataObject** has one non-template form, 0x009C21D0
`(const UIData *, UITypeID, const char *, bool optional)` ret 0x10, which always starts at the
mediator's own page. Missing object: `Fatal` when not optional, `Warning` when optional. Wrong
type: `Fatal`. No code data property: `GetChild(name)` on the page, `Fatal` when that fails and
the object is not optional. The template instances (for example `getCodeDataObject<UIButton>`
0x009C2DB0, ret 0x14) call it, test `IsA`, and call `Fatal` when not optional.

**GameNetworkMessage.** The message count table is at 0x01946450 and the message name table at
0x0194643C (constructor 0x00ACB270). 0x00ACB270 is the constructor from a string, 0x00ACB880 the
copy constructor.

**Unicode::emptyString.** The target has one copy per source file (a `const` object at namespace
scope has internal linkage). All are empty. Our single object is bound to the copy at 0x0191D7F8
(built by the static initialiser 0x0070B4A0, returned by `GuildObject::getGuildAbbrevUnicode`).

## Change

- `UiMemoryBlockManager` rewritten from the code above. `UiMemoryBlockManagerMacros.h` gives a
  class `install`, `remove`, `operator new`, placement `operator new`, `operator delete` and a
  pointer `ms_memoryBlockManager`. The 13 classes use it; `UIBaseObject` no longer does.
  `SetupUi::install` and `remove` call them in the observed order.
- `UIText`: `mComposition` and `mCompositionAttrs` are members at 0x1A0 and 0x1AC.
- 62 registry rows named (`UiMemoryBlockManager::*`, `<class>::install` and so on).
- `StringId::localize`: the four Pre-CU signatures. One caller changed.
- `CuiMediator::getCodeDataObject`: the non-template form rebuilt from 0x009C21D0. The templates
  call it. The root-page overloads stay for later-era windows and hand over to it when the root
  page is the mediator's own.
- `STRICT_DATA_FATAL` is `FATAL`.
- New `data/recomp/pair_manual.tsv`: hand-placed function pairs with one evidence note per row
  (19 rows: 13 `operator new`, 4 `localize`, 2 constructors). `gen_hooks.py` reads it before the
  computed pairs.
- `data/recomp/global_manual.tsv`: 13 pool pointers, the manager's flag, the two message tables,
  `Unicode::emptyString`, `ShaderPrimitiveSorter::ms_currentCameraPosition` (0x0192350C, stored by
  `setCurrentCamera` 0x00773530).

## Result

Element sizes passed by our 13 installs equal the observed ones (12 did before the `UIText`
fix). Hook table 19,021 to 19,646 rows; rows rejected for touching library data 4,527 to 3,956;
candidates 12,976.

Login check on this build: PASS with 5,919 live functions (figure difference 2.2) and with 6,272
(figure difference 1.6) after adding 353 functions from the fifth test wave.

## A hole in the static checks

Two functions the fifth wave had accepted on the previous build crashed the client on this one:
`CreatureObject::addedToContainer` (0x00436D90) calls `CreatureObject::checkWearing`
(0x00437450), whose body is later-era and calls our `SkeletalAppearance2::isWearing`. That
function has no counterpart in the registry, so it runs as our code on the target's object and
reads a worn-object list the target lays out differently (access violation at +0x20).

The field and slot checks compare a hooked function with its original. A callee that has no
pair is not compared with anything. Both functions are parked. Inferred, not yet measured: other
candidates reach unpaired callees that read class members.
