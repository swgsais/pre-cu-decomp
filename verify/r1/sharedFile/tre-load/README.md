# R1 — TreeFile TRE-load differential

**Level:** R1 (data-driven differential) — `docs/methodology.md`
**Area:** sharedFile (TreeFile / Iff / AbstractFile stack)
**D3 exit check:** "Win32 harness loads Pre-CU TREs via reconstructed TreeFile;
R1 tests pass on the full TRE manifest."

## What it checks

Feed the same `.tre` (tree) file to **both** the target's
`TreeFile::open` (hooked, in the real client) and the reconstruction's
`TreeFile::open` (in the Win32 harness), then compare:

1. **File listing** — the set of file names the tree reports
   (`exists()` over the tree's file table, and `getFileSize()` for each).
2. **Open + read** — for a sample of files, `TreeFile::open(name)` then read
   the whole body; compare bytes against the target's read of the same file.
3. **Zlib path** — for zlib-compressed entries, compare the decompressed
   bytes (exercises ZlibFile → ZlibCompressor → MemoryFile).
4. **IFF path** — for `.iff`/`.tre` chunked entries, compare the parsed
   chunk structure (exercises Iff).

A pass means the reconstructed file stack produces byte-identical results to
the target for the same input.

## Inputs

- **TRE fixtures:** the Pre-CU `.tre` tree files (the "full TRE manifest").
  Captured from the target install / Pre-CU server and stored in
  `<decomp-vault>/raw-exports/verify/r1/tre-load/` (not committed).
- **Target hook:** a small patch to the real client that, on
  `TreeFile::open`, logs the resolved path + first N bytes + file size to a
  side channel. Stored in the vault.

## Procedure

1. Harness calls `TreeFile::install()`, registers the same search paths the
   target uses, and opens each TRE in the manifest via `TreeFile::open`.
2. For each file the tree lists, the harness records
   `{name, size, sha256(body)}`.
3. The target hook records the same for the same TREs.
4. Compare the two record sets.

## Expected-result schema

```json
{
  "tre": "<tre filename>",
  "files": [
    { "name": "<path in tree>", "size": 12345, "sha256": "<hex>", "zlib": false }
  ],
  "openFailures": [ { "name": "...", "target": "ok|missing", "recomp": "ok|missing" } ]
}
```

Pass = for every file in the manifest, `target` and `recomp` agree on
presence, size, and body sha256, and `openFailures` is empty.

## Status

**Linux-side driver: built and passing (2026-12-05).** The reconstructed file
stack now loads and reads the full `/data/swg-tre` manifest as a real 32-bit
ELF on Linux — see `driver/` and
`docs/findings/2026-12-05-r1-linux-driver.md`.

```
verify/r1/sharedFile/tre-load/driver/build.sh
<rig>/build/r1-driver/r1-tre-load /data/swg-tre 500
```

Result (500 samples, 99 trees): 179,637 files enumerated; 494/494 opened
samples read back with `length() == getFileSize()` (0 size mismatches) and
byte-identical on re-read (0 determinism failures); 418 zlib-compressed.
6 dangling TOC entries (1.2%, duplicate/patch-tree names whose stored CRC ≠
`Crc::calculate(name)`) are reported separately — a manifest data property,
not a parse error.

The driver compiles the reconstructed units `-DPLATFORM_WIN32` (the target's
code paths) with the Win32 API emulated on POSIX (`driver/win32_emul.cpp`),
using the real 32-bit glibc/libstdc++ via `tools/m32-g++`.

**Target-differential half: still pending.** The full R1 exit check compares
the reconstruction against the *real client's* `TreeFile::open` byte-for-byte.
That needs the Win32/MSVC harness plus captured target fixtures (the vault
`raw-exports/verify/` is still empty) and a run on the remote Windows box. The
Linux driver validates the reconstruction standalone; the differential will
confirm it against the target and fully attribute the dangling entries.
