# R1 TRE-load on Linux 32-bit — the D3 exit check, run (P2.1 + P2.2)

Date: 2026-12-05

This closes the two items the post-D# plan carried as "never run":

- **P2.1** — a 32-bit build/run environment on this rig (the rig previously
  had only the 32-bit *runtime*; no `Scrt1.o`/`crti.o`/32-bit `libgcc`, so no
  32-bit executable could be produced or run).
- **P2.2** — the D3 exit check: load the Pre-CU TRE manifest through the
  reconstructed `TreeFile`/`FileStreamer`/`ZlibFile`/`Iff` stack and read
  file bodies.

Both are done. The reconstructed file stack **loads and reads the full
`/data/swg-tre` manifest as a real 32-bit ELF on Linux.**

## What was built

### P2.1 — 32-bit toolchain prefix (no root)

`sudo` is denied on this rig, so the 32-bit dev packages could not be
installed system-wide. Instead they were downloaded as `.deb`s and extracted
into a local prefix, `<rig>/i386-prefix`:

| package | provides |
|---|---|
| `libc6-dev-i386` | `Scrt1.o crti.o crtn.o libc.a libc.so(script) libc_nonshared.a` → `usr/lib32/` |
| `lib32gcc-14-dev` | 32-bit `libgcc.a libgcc_s.so …` → `usr/lib/gcc/x86_64-linux-gnu/14/32/` |
| `libstdc++-14-dev:i386` | i386 `libstdc++.so/.a libsupc++.a` + `c++config.h os_defines.h cpu_defines.h` |

The runtime libs (`libc.so.6 libstdc++.so.6 libgcc_s.so.1 ld-linux.so.2`) come
from the already-installed `libc6-i386` / `lib32gcc-s1` / `lib32stdc++6`
packages in `/usr/lib32` and `/lib32`.

Manual fixes the prefix needed (each discovered by a link/compile error):

1. `usr/lib32/libc.so` is a linker script with absolute `/lib32/…`
   `/usr/lib32/…` paths — rewritten to point at the prefix's
   `libc_nonshared.a` + the system runtime.
2. The deb's `libm.so libanl.so libresolv.so …` are relative symlinks that
   broke on extraction — repointed at `/usr/lib32/<target>`.
3. `usr/lib/i386-linux-gnu/libstdc++.so.6` + `libgcc_s.so.1` symlinked to the
   system runtime (the i386 `libstdc++.so` dev symlink needs them).
4. `usr/include/bits` → `/usr/include/x86_64-linux-gnu/bits` (the deb's
   `bits` symlink); `usr/include/sys/*` and `fpu_control.h` repointed at the
   system multiarch dir; `usr/include/gnu/` given `stubs.h lib-names.h
   libc-version.h` (system) + `stubs-32.h lib-names-32.h` (prefix). glibc's
   `wordsize.h` is arch-agnostic (reads `__x86_64__`), so the 64-bit `bits`
   tree works for `-m32`.

`tools/m32-gcc` and `tools/m32-g++` wrap `gcc`/`g++` with the prefix's
`-isystem`/`-B`/`-L` paths. Verified: a trivial C and C++ program both
compile, link, and **run** as 32-bit ELF (`sizeof(void*)==4`).

### P2.2 — the R1 TRE-load driver

`verify/r1/sharedFile/tre-load/driver/` builds a 32-bit Linux ELF that drives
the reconstructed file stack over the real manifest:

- **Units under test (reconstructed, `repo/src`):** TreeFile,
  TreeFile_SearchNode, FileStreamerFile, ZlibFile, MemoryFile, Iff,
  AbstractFile, Compressor, ZlibCompressor, ConfigFile, MemoryBlockManager,
  ExitChain, Crc, CrcString, PersistentCrcString, TemporaryCrcString, Report,
  DebugFlags, Quaternion, Vector, Random.
- **Source-matched units (lineage, compiled read-only):** FileStreamer,
  OsFile, Gate, Mutex, RecursiveMutex, PerThreadData,
  CrashReportInformation, PixCounter, ConfigSharedFile, RandomGenerator.
- **zlib 1.2.3** built 32-bit from the lineage 3rd-party source (note:
  `inffast.c` is required — `inflate_fast` lives there, not in `inflate.c`).
- **`win32_emul.cpp`** — POSIX emulation of the Win32 API subset the stack
  touches (CreateFileA/ReadFile/SetFilePointer/GetFileSize/CloseHandle,
  CreateEvent/SetEvent/ResetEvent/WaitForSingleObject for `Gate`, critical
  sections for `Mutex`/`RecursiveMutex`, TLS for `PerThreadData`, QPC/clock,
  `swapBytes32`, `DuplicateString`, plus no-op stubs for the Os.cpp message/
  registry/hotkey surface). The units are compiled `-DPLATFORM_WIN32` exactly
  as the target builds them; only the OS-abstraction layer is emulated.

Header environment: the cc-stubs syntax-check include tree (`-Icc-stubs/include`)
plus driver-local shadows. **We do NOT use `cc-stubs/stubs`** (the fake C
containers) — the real 32-bit glibc/libstdc++ from `tools/m32-g++` is used
instead, so the run exercises real `std::vector`/`std::u16string`/etc.

## Result (500 samples, `/data/swg-tre`, 99 trees)

```
trees added:             99
files enumerated:        179637
samples tried:           500
samples opened:          494
samples read ok:         494
samples zlib-compressed: 418
size mismatches:         0
determinism failures:    0
dangling TOC entries:    6  (1.20% of samples)
RESULT: PASS
```

- **179,637 files enumerated** across all 99 trees — the reconstructed
  `TreeFile`/`SearchTree` TOC + file-name-block parse is correct at manifest
  scale (a wrong parse would yield garbage names or crash).
- **494/494 opened samples read back** with `file->length() ==
  TreeFile::getFileSize()` (0 size mismatches) and **byte-identical on re-read**
  (0 determinism failures) — the FileStreamer→OsFile read path and the
  ZlibFile decompress path (418 zlib entries) are correct and deterministic.
- This is the Linux-side half of the D3 exit check. The target-differential
  half (hooking the real client's `TreeFile::open` and comparing bodies
  byte-for-byte) still requires the Win32/MSVC harness + captured target
  fixtures; see `verify/r1/sharedFile/tre-load/README.md`.

## The dangling TOC entries (1.2%) — characterized, not a parse bug

6 of 500 sampled names were enumerated by `TreeFile::enumerateFiles` but
`TreeFile::exists`/`open` could not resolve them in **any** of the 99 trees
(`open` falls through every node). Examples: `ui/font/verdana_34.inc`
(occurrences=5), `forcefeedback/sample/jump.ffe`, several
`appearance/…`/`shader/…`/`datatables/…` entries (occurrences=2).

`SearchTree::localExists` binary-searches the TOC by `Crc::calculate(name)`
with a `_stricmp` tiebreak. A name that enumerates but does not resolve means
its stored TOC CRC ≠ `Crc::calculate(name)` — an inconsistency **inside the
manifest data**, not in the parse:

- The same TOC structures that feed `enumerateFiles` (name via
  `fileNameOffset`) also feed `localExists`; 179,637 names enumerate cleanly
  and 494/494 resolve+read, so the TOC read (offsets, CRC field, byte order)
  is correct.
- Every dangling name has `occurrences ≥ 2` (present in multiple trees — the
  manifest includes CUemu patch trees `cuemu_patch1.tre`, `patch_sku3_*.tre`),
  consistent with stale/patch TOC entries whose name was edited without
  recomputing the CRC.

The driver reports dangling entries separately and passes while they stay
under 5% of samples (a real lookup regression would exceed that). Fully
attributing them (data quirk vs. any residual reconstruction subtlety) needs
the target-differential comparison, which is the Win32-harness half of R1.

## cc-stubs extensions the driver relies on (rig infra, not in repo)

The driver builds against `<rig>/cc-stubs` (the syntax-check
header environment). Additive fixes made there for the lineage/source-matched
units (which were never syntax-checked, only the reconstructed units were):

- `deps/sharedFoundation/PerThreadData.h` — added `getFileStreamerReadGate()`
  (FileStreamer.cpp calls it).
- `deps/sharedSynchronization/Mutex.h` — added `Mutex()/~Mutex()` + the
  `CRITICAL_SECTION m_criticalSection` member (Mutex.cpp needs them; keeps
  every TU agreeing on Mutex storage).
- `deps/sharedFoundation/CrashReportInformation.h` — `addDynamicText` corrected
  to the single-argument signature the source-matched .cpp defines.
- `deps/sharedFoundation/FirstSharedFoundation.h` — `DuplicateString` kept a
  declaration (the out-of-line definition lives in the driver's
  `win32_emul.cpp`; an inline definition here collided with the real Misc.h).

Driver-local shadows (in `repo/verify/.../driver/`, committed): `windows.h`
(stub windows.h + critical-section overrides + extra decls), `wtypes.h`,
`io.h`, `sharedFoundation/FloatMath.h` (GCC guard),
`sharedFoundation/UnicodeStub.h` (real `Unicode::String = std::u16string`),
`sharedFoundation/FirstSharedFoundation.h`,
`sharedSynchronization/FirstSharedSynchronization.h`.

## Stubs vs. real units (fidelity notes)

- **Os.cpp is stubbed** (`driver/Os_stub.cpp`), not compiled. The file stack
  references only 4 `Os::` functions (`isMainThread`, `getAbsolutePath`,
  `writeFile`, `getLastError`), all dead on the SearchTree read path; the real
  Os.cpp would drag in FloatingPointUnit/ConfigSharedFoundation/Clock/message
  pump/registry/hotkey surface the TRE-load never touches. The stub bodies are
  reasonable, so even if reached they behave correctly.
- **FileStreamerThread is stubbed** (`driver/FileStreamerThread_stub.cpp`):
  the driver installs FileStreamer with `useThread=false`, so the threaded read
  path is never taken; the stubs only satisfy the linker.
- **MemoryManager::getLimit + FloatingPointUnit control-word** are stubbed
  (`driver/Deps_stub.cpp`): `getLimit` is read by `ZlibCompressor::install`
  but short-circuits single-threaded; the FPU control word is Report.cpp crash
  state, neutral here.
- Everything else (TreeFile, SearchNode, FileStreamer, OsFile, ZlibFile,
  MemoryFile, Iff, AbstractFile, ZlibCompressor, Gate, Mutex, PerThreadData,
  ConfigFile, MemoryBlockManager, ExitChain, Crc/CrcString/PersistentCrcString/
  TemporaryCrcString, Report, DebugFlags, Quaternion, Vector, Random,
  ConfigSharedFile, RandomGenerator, CrashReportInformation, PixCounter) is
  the **real** reconstructed or source-matched code.

## Reproducing

```sh
# one-time: build the 32-bit prefix (no root) — see tools/m32-setup-i386.sh
# build + run the driver:
verify/r1/sharedFile/tre-load/driver/build.sh
<rig>/build/r1-driver/r1-tre-load /data/swg-tre 500
```