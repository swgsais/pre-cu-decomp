# S2 — file-stack layout asserts

**Level:** S2 (layout asserts) — `docs/methodology.md`
**Area:** sharedFile / fileInterface / sharedCompression
**Units under test:** AbstractFile, StdioFile, MemoryFile, ZlibFile,
FileStreamerFile, Compressor, ZlibCompressor (the D3 file stack).

## What it checks

`layout_asserts.h` holds `static_assert(sizeof(...) == N)` and
`static_assert(offsetof(Class, member) == N)` against target-derived values.
The asserts fire at compile time of the Win32 harness (or any 32-bit build of
the reconstructed units). A pass means the reconstructed class layouts are
byte-for-byte the target's.

## Target-derived ground truth

| Value | Source (target VA) |
|---|---|
| `sizeof(MemoryFile) == 0x14` | `MemoryFile::install` element size, `0x00A9B310` |
| `sizeof(ZlibFile) == 0x1c` | `ZlibFile::install` element size, `0x00A9AEE0` |
| `sizeof(FileStreamerFile) == 0x1c` | `FileStreamerFile::install` element size, `0x00A9B820` |
| member offsets | decompiled constructors / accessors (see registry `evidence`) |

`sizeof` values come from the `MemoryBlockManager` element-size argument in
each class's `install()` — the pooled allocator is sized to `sizeof(Class)`,
so the argument is a direct target measurement, not an inference.

## How to run

The asserts are header-only. The Win32 harness includes
`verify/s2/sharedFile/file-stack-layout/layout_asserts.h` from a TU that has
the reconstructed units' headers on its include path. Compile failure = fail;
clean compile = pass. (Cannot be run on the Linux rig — no MSVC/Win32.)

## Expected result

`pass` — all `static_assert`s hold. Any failure names the offending
`sizeof`/`offsetof` and the expected value.
