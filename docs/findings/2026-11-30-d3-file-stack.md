# D3 foundation units: the file stack (TreeFile / Iff / AbstractFile)

Date: 2026-11-30

D3 (docs/roadmap.md) asks to "reconstruct and verify foundation, file
(TreeFile/IFF), math, archive," with the exit check "Win32 harness loads
Pre-CU TREs via reconstructed TreeFile; R1 tests pass on the full TRE
manifest." This pass reconstructs the **file stack** — the critical path for
that exit check — from the top of the `AbstractFile` interface down to
`TreeFile` and its search nodes.

## Scope

10 translation units, 222 functions, all promoted to `reconstructed` in
`symbols/functions.csv` and placed under `src/` at their original relative
paths:

| Unit | Functions | Notes |
|---|---|---|
| `fileInterface/.../AbstractFile.cpp` | 9 | base interface; 13-slot vtable |
| `fileInterface/.../StdioFile.cpp` | 13 | + `StdioFileFactory::createFile` |
| `sharedFile/.../MemoryFile.cpp` | 16 | pooled allocator |
| `sharedCompression/.../Compressor.cpp` | 3 | abstract base |
| `sharedCompression/.../ZlibCompressor.cpp` | 8 | zlib + memory pool |
| `sharedFile/.../ZlibFile.cpp` | 20 | lazy decompress |
| `sharedFile/.../FileStreamerFile.cpp` | 16 | ranged view over a `FileStreamer::File` |
| `sharedFile/.../Iff.cpp` | 64 | IFF reader/writer (non-polymorphic) |
| `sharedFile/.../TreeFile.cpp` | 17 | search dispatch, `open()` |
| `sharedFile/.../TreeFile_SearchNode.cpp` | 56 | SearchNode/PathA/Absolute/Tree/TOC/Cache/CachedFile |

Every unit passes a `g++ -m32 -fsyntax-only` check against a minimal stub
include tree (the Linux rig has no MSVC/Win32, so this is a syntax/structure
check, not the S1 Win32 build the methodology calls for).

## Method

Each unit was seeded from the lineage file (`config/base.lock.json` commit
f82a52e), then reconciled against the target's Ghidra decompiled C:

1. Read the lineage `.h`/`.cpp`.
2. For each function, read its decompiled C and compare body, call targets,
   constants and member offsets.
3. Where the target differs from the lineage (a later revision changed the
   code), write what the **target** does and mark it `// DIVERGENCE:`.
4. Verify member layout against the decompiled constructors/accessors and the
   `install()` element-size argument (== `sizeof`).
5. Syntax-check with `g++ -m32`.

The lineage proved to be very close to the 2005 target for this stack — the
bodies matched in nearly every case, with a small number of later-added
safety checks that the target does not have.

## Divergences found (target vs lineage)

- **`ZlibFile::decompress`** (`0x00A9B170`): the target **discards** the
  `ZlibCompressor::expand()` return value. The lineage later added a
  `FATAL(...)` check (CONSULT-55) to fail loud on a short/corrupt inflate.
  Reconstructed to match the target (result discarded); the lineage check is
  noted in the header comment.
- **`AbstractFile::readEntireFileAndClose`**: the target discards the
  `read()` result (the lineage `assert` is compiled out in the release build).
  Behavior is otherwise identical.

No other body-level divergences were found in the file stack.

## Layout / vtable findings

- **`AbstractFile`** has a **13-slot vtable** (verified against the raw bytes
  at `0x01600D34`): slot 0 is the scalar deleting destructor, slots 1–12 are
  the 12 virtual functions in declaration order (7 pure: isOpen/length/tell/
  seek/read/write/close; 5 implemented: flush/readEntireFileAndClose/
  isZlibCompressed/getZlibCompressedLength/getZlibCompressedDataAndClose).
  The presence of the scalar deleting destructor proves the destructor is
  virtual. `StdioFile` has the identical 13-slot shape.
- **`AbstractFileFactory`** is a real (abstract) base in the target:
  `bases.csv` shows `StdioFileFactory` and `TreeFile::TreeFileFactory` both
  derive from it, and each derived factory's vtable has a single
  `createFile` slot. The target factory has no virtual destructor (unlike the
  lineage), so it is declared without one.
- **`sizeof`** (from `install()` element-size arguments): `MemoryFile`
  0x14, `ZlibFile` 0x1c, `FileStreamerFile` 0x1c. Member offsets for each
  class are asserted in `verify/s2/sharedFile/file-stack-layout/`.
- **`Iff`** is non-polymorphic (no vtable). Layout: fileName@0,
  maxStackDepth@4 (=64), stackDepth@8, stack@12, length@16, data@20,
  inChunk@24, growable@25, nonlinear@26, ownsData@27 — verified against the
  decompiled constructors.

## Verification status

- **S2 (layout asserts):** definitions written in
  `verify/s2/sharedFile/file-stack-layout/`. The asserts are target-derived
  and ready to compile into the Win32 harness; they cannot be run on the
  Linux rig (no MSVC).
- **R1 (TRE-load differential):** definition written in
  `verify/r1/sharedFile/tre-load/`. The reconstructed units are ready; the
  TRE fixtures and target hook are not yet captured (vault
  `raw-exports/verify/` is empty), so the test cannot run yet.
- **D3 exit check** (Win32 harness loads Pre-CU TREs via reconstructed
  TreeFile) is **not yet satisfiable** on this rig: it needs the MSVC/Win32
  harness build plus the TRE fixtures. The reconstructed file stack is the
  prerequisite and is now in place.

## Syntax-check harness

The `g++ -m32` stub include tree used for the checks above is preserved at
`<rig>/cc-stubs/` (README there: layout, usage, how to extend
it for the next units). It is a syntax/structure check, not the S1 Win32 build.

## Remaining D3 work (not done this pass)

The file stack is the critical path, but D3 also lists foundation, math and
archive units. Still `reconstructed: 0` in the plan: the sharedFoundation
units (CrcString, BitArray, ExitChain, MemoryBlockManager, Os,
PersistentCrcString, TemporaryCrcString, ...), the sharedMath units
(Vector, Quaternion, Transform, ...), and the archive units. These are the
next queue.

## Tooling note

`recomp_plan.py` derives the unit list from `data/crosswalk/class_source.csv`,
which only tracks **polymorphic** RTTI classes. `Iff` is non-polymorphic, so
its unit does not appear in the plan/`units.cmake` even though it is
reconstructed and required by `TreeFile`. The plan therefore undercounts the
file stack (shows 8/31 units, 158/222 functions). This is a pre-existing
limitation of the crosswalk, not a gap in the reconstruction.
