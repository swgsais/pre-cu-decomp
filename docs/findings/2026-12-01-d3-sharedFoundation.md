# D3 foundation units: sharedFoundation

Date: 2026-12-01

D3 (docs/roadmap.md) asks to "reconstruct and verify foundation, file, math,
archive." The file stack (TreeFile/IFF/AbstractFile) was done in
`2026-11-30-d3-file-stack.md`. This pass reconstructs the **sharedFoundation**
units — the string/CRC, memory, threading-adjacent and Win32 `Os` foundation
that nearly every other library depends on.

## Scope

15 translation units, 295 functions, all promoted to `reconstructed` in
`symbols/functions.csv` and placed under `src/` at their original relative
paths:

| Unit | Functions | Notes |
|---|---|---|
| `shared/BitArray.cpp` | 20 | dynamic bitset; target drops the embedded `m_defaultData[16]` |
| `shared/CommandLine.cpp` | 61 | argv parsing, `@file` response files |
| `shared/ConstCharCrcLowerString.cpp` | 3 | |
| `shared/ConstCharCrcString.cpp` | 9 | |
| `shared/CrcLowerString.cpp` | 8 | |
| `shared/CrcString.cpp` | 13 | abstract CRC-string base |
| `shared/DataResource.cpp` | 8 | |
| `shared/ExitChain.cpp` | 10 | static shutdown chain |
| `shared/MemoryBlockManager.cpp` | 19 | pooled allocator + nested `Allocator` |
| `shared/MessageQueue.cpp` | 16 | double-buffered message queue |
| `shared/MessageQueueDataTemplate.cpp` | 1 | template instantiation |
| `shared/PersistentCrcString.cpp` | 12 | pooled CRC strings (8/16/… byte pools) |
| `shared/TemporaryCrcString.cpp` | 11 | |
| `shared/Watcher.cpp` | 53 | `Watcher<T>`/`ConstWatcher<T>`/`WatchedByList` (template) |
| `win32/Os.cpp` | 51 | Win32 window/message/hook subsystem |

Every unit passes a `g++ -m32 -fsyntax-only` check against the stub include
tree at `<rig>/cc-stubs/` (the Linux rig has no MSVC/Win32, so
this is a syntax/structure check, not the S1 Win32 build the methodology calls
for).

## Method

Same as the file stack: seed each unit from the lineage file (`config/
base.lock.json` commit f82a52e), then reconcile every function against the
target's Ghidra decompiled C — body, call targets, constants and member
offsets. Where the target differs, write what the **target** does and mark it
`// DIVERGENCE:`. Layout is verified against the decompiled constructors/
accessors and `install()` element-size arguments.

The lineage was very close to the 2005 target for most of these units (the
CrcString family, MemoryBlockManager, MessageQueue, Watcher and CommandLine
matched with no body-level divergences). The divergences concentrate in
BitArray, Os and one ExitChain path.

## Divergences found (target vs lineage)

- **`BitArray`** (19 markers): the 2005 target **drops the embedded
  `m_defaultData[16]` storage** the lineage keeps, and heap-allocates
  `m_arrayData` from the default constructor on. This changes the copy
  constructor (always re-allocates), `clear()` (zeroes `m_arrayData` only, does
  not reset the size fields), the range checks, and the byte-count/shift
  arithmetic throughout. Reconstructed to the target's heap-based layout.
- **`Os`** (7 markers):
  - `installCommon` has a **target-only hardware / crash-report block** absent
    from the lineage: `GlobalMemoryStatus` → `CrashReportInformation::
    addStaticText("Ram: %dmb\n", …)`, `GetVersionEx` → OS-version strings
    ("Windows 98/Me/2000/XP"), `GetSystemInfo` → `ms_numberOfProcessors`, and
    a `HKEY_LOCAL_MACHINE\HARDWARE\…\CentralProcessor\0` `~MHz` registry read.
    A target-only global `DWORD ms_numberOfProcessors` was added.
  - `installCommon` does **not** call `GetCurrentDirectory` (the lineage seeds
    `ms_programStartupDirectory` / `getProgramStartupDirectory()`; the target
    has neither).
  - `WindowProc` has a **target-only `case 0x216`** (not a standard Win32
    message) that clamps the window rect to `ms_otherAdapterRects`; the target
    has **no** Phase-19/Utinni size-move code (`ms_inSizeMove` /
    `ms_sizeChangePending` / `WM_SIZE` case) the lineage added.
  - `updateFocusState` has **no** `ms_focused` edge guard (the lineage guards
    the hook calls on the actual focus transition).
  - `launchBrowser` **keeps** a caller-supplied `http://` prefix (the lineage
    does `URL = website`, discarding the prefix).
  - The target is a **production** build (`PRODUCTION==1`): `handleDebugMenu` /
    `enablePopupDebugMenu` / `requestPopupDebugMenu` are empty, matching the
    decompiled bodies. Those bodies are kept inside `#if PRODUCTION == 0` so
    they compile out.
- **`ExitChain`** (1 marker): `remove` has no process-wide shutdown-phase hook
  the lineage added.
- **`CrcString`** (2 markers, header): the two virtual `set()` overloads are
  declared in **reverse order** vs the lineage — `set(char const*, uint32)` in
  vtable slot 3, `set(char const*, bool)` in slot 4 (verified against the
  vtable at `0x015EA570` and the derived-class vtables).

## Layout / vtable findings

- **`CrcString`** is an abstract base: `{vptr, m_crc}`, `sizeof == 8`,
  `m_crc@4` (ctors `0x00AA2D70`/`0x00AA2DC0`). 5-slot vtable: deleting dtor,
  `getString`, `clear`, `set(char const*, uint32)`, `set(char const*, bool)`.
- **`MemoryBlockManager`**: `{m_name@0, m_shared@4, m_currentNumberOfElements@8,
  m_allocator@0xC}`, `sizeof == 0x10`, non-polymorphic (no vptr). The nested
  `Allocator` is non-polymorphic, 8 words (`sizeof == 0x20`):
  `m_referenceCount@0, m_firstBlock@4, m_firstFreeElement@8, m_elementSize@0xC,
  m_elementsPerBlock@0x10, m_currentNumberOfBlocks@0x14,
  m_maximumNumberOfBlocks@0x18, m_numberOfAllocatedElements@0x1C`.
- **`MessageQueue`**: five pointers (`sizeof == 0x14`): `m_messageQueue1@0,
  m_messageQueue2@4, m_messageQueueRead@8, m_messageQueueWrite@0xC,
  m_notification@0x10`. The private nested `Message` is 4 words (16 bytes):
  `m_message@0, m_value@4, m_data@8, m_flags@0xC`.
- **`Os::MAX_PATH_LENGTH == 512`** (not 260): the target's
  `TemporaryCrcString::BUFFER_SIZE` is 512 and asserts `BUFFER_SIZE ==
  Os::MAX_PATH_LENGTH`; `PersistentCrcString` uses `char buffer[Os::
  MAX_PATH_LENGTH]`.
- Layout asserts for CrcString / MemoryBlockManager / MessageQueue are in
  `verify/s2/sharedFoundation/foundation-layout/`.

## Registry fix: `0x00AA2570` mislabel

The crosswalk had labeled `0x00AA2570` as `ConfigSharedFoundation::getDemoMode`,
but the decompiled body is a reference-count decrement
(`--m_referenceCount; return m_referenceCount <= 0;`) sitting in the middle of
the `MemoryBlockManager::Allocator` method block (between `fetch` at
`0x00AA2560` and `getReferenceCount` at `0x00AA2580`). It is
`MemoryBlockManager::Allocator::release`. The registry row was corrected
(rename + `reconstructed` + unit) and the real `ConfigSharedFoundation`
functions are the separate block at `0x00AA7740`+. There is no distinct
`getDemoMode` row in this build.

## Tooling fix: `recomp_plan.py` undercount

`recomp_plan.py` derived `units.cmake` from `data/crosswalk/class_source.csv`,
which only tracks **polymorphic** RTTI classes. Five sharedFoundation units —
`Os` (all-static), `Watcher<T>` / `MessageQueueDataTemplate<T>` (templates),
`ExitChain` and `MemoryBlockManager` (non-polymorphic) — are absent from
`class_source.csv`, so their reconstructed units were missing from
`units.cmake` even though they are required by the build. `recomp_plan.py` now
also unions in every unit named by a `reconstructed`/`verified` registry row
(the source of truth, `symbols/functions.csv`), normalizing the registry's
repo-root-relative `src/…` unit paths to the plan's `src/`-relative form. All
15 sharedFoundation units now appear in `recomp/units.cmake`
(`RECOMP_UNIT_COUNT` 18 → 25 across D3).

## Verification status

- **S2 (layout asserts):** definitions written in
  `verify/s2/sharedFoundation/foundation-layout/`. Target-derived and ready to
  compile into the Win32 harness; cannot be run on the Linux rig (no MSVC).
- **Syntax:** all 16 sharedFoundation units pass `g++ -m32 -fsyntax-only`.
- **D3 exit check** (Win32 harness) is still gated on the MSVC/Win32 build plus
  the TRE fixtures; the sharedFoundation units are now in place as a
  prerequisite.

## Follow-up D3 units (same day)

Two more D3 units were reconstructed after the initial 15:

- **`sharedFoundation/ConfigFile.cpp`** (56 fns) — the static config-file
  system (SectionMap of Section → KeyMap of Key → ElementList of Element).
  DIVERGENCE vs lineage: the target drops the lazy-add machinery (Key has no
  `m_lazyAdd`, Section has no `removeKey`/`getKeyCount`/`dump`, the default
  `getKey*` overloads take 3 args and never create sections/keys, and there are
  only 3 statics — `.include ` is hardcoded in `processLine`). Layouts:
  Element `{vtable, m_entry}` 8 B; Key `{vtable, m_elements, m_name}` 12 B;
  Section `{m_keys, m_name}` 8 B. This completes the sharedFoundation library
  (16 units).
- **`localization/LocalizedStringTable.cpp`** (17 fns reconstructed) — the
  localized-string table. DIVERGENCE vs lineage: the target's `m_name`/
  `m_filename` are 12-byte strings and `m_map`/`m_nameMap` are 12-byte rbtrees
  (the lineage is a modernized seed using `std::string`/`std::map`), the target
  has an extra `LocalizedStringTable(const char *filename)` ctor, and
  `getLocalizedString`/`getIdByName` are out-of-line. `sizeof == 0x40`, 1-slot
  vtable (deleting dtor).

### Registry fix: `0x011919E0` mislabel

The crosswalk labeled `0x011919E0` as `LocalizedStringTable::setVersion`, but
the decompiled body is an **rbtree insert** (descends the tree, allocates a
node via `_STL____node_alloc`, links it in, bumps the size) — an STL
`std::map::insert` helper misattributed to the class. The real `setVersion`
(`m_version = version;`) is inlined in the target (the loaders store
`m_version` directly). `0x011919E0` was therefore **excluded** from the
reconstructed marking (left `named`), and the other 17 LocalizedStringTable
functions were promoted.

## Remaining D3 work (not done this pass)

The remaining D3 libraries, by function count (from `symbols/functions.csv`):
**archive** (966), **sharedIoWin** (71), **sharedUtility** (~44, the DataTable
family), **sharedThread** (34), **sharedDebug** (26), **sharedMath** (11,
template-scattered SpatialSubdivision). The sharedFoundation and localization
units are now complete. Note the D3 *exit check* (TRE loading via TreeFile) is
satisfiable with what is done — the file stack plus sharedFoundation are in
place; it only needs the MSVC/Win32 harness build and the TRE fixtures (the
vault `raw-exports/verify/` is still empty).
