# Methodology

The pipeline runs per subsystem, and inside a subsystem per translation unit.

```text
 target.exe ──► 1 analysis ──► 2 symbolization ──► 3 lineage match ──► 4 reconstruct ──► 5 verify
   (locked)      Ghidra full     exports, RTTI,      per-function         src/<unit>       static +
                 analysis        vtables, strings    crosswalk vs         Win32 build      runtime diff
                                                     f82a52e tree
```

## 1. Analysis

- Ghidra 12.0 project `pre-cu-decomp-119-798` in the vault, full default x86
  PE analysis, no timeout, 48 GB heap (`<decomp-vault>/bin`).
- Ghidra's RTTI analyzer runs by default. Our own RTTI tables in `data/rtti/`
  are an independent cross-check.
- Inventory export: `tools/ghidra/ExportFunctionInventory.java` writes
  `<decomp-vault>/raw-exports/function-inventory.tsv`. Only aggregates are
  committed (`data/status.json`).

## 2. Symbolization

Applied back into Ghidra with `tools/ghidra/ApplyRepoSymbols.java`. Names are
applied as `IMPORTED`, so analyst edits always win.

1. Exports: 78 decorated names (done).
2. Vtables: label every vtable `Class::vftable`. Slot 0 of most classes is the
   scalar deleting destructor. Remaining slots map to virtual declaration order
   in the lineage header once the base-class slot prefix is subtracted.
3. Strings: profiler blocks, `DEBUG_FATAL`/`WARNING` text, IFF tags, datatable
   and UI paths, message names (`MessageQueue*`, `GameNetworkMessage` names
   hashed with CRC). Each unique string xref names or locates its user.
4. Constructors and destructors: vtable stores identify them. Member layout
   comes from constructor field initialization.
5. CRT/STLport/third-party: identify by signature (FID or byte patterns) and
   tag them `runtime`, out of reconstruction scope.

## 3. Lineage match

For each named function, find its counterpart in the lineage tree
(`config/base.lock.json`). Compare call targets, constants, string references,
branch structure and member offsets.

- Agreement: `source-matched`, with `lineage` set to `path:line`.
- Disagreement or no counterpart: `divergent`, with a short diff note. All 24
  binary-only classes start here.

The lineage tree is a restoration fork. Some classes there (for
example the combat queue UI) are restoration work, not original code. A match
against such a file needs extra scrutiny.

## 4. Reconstruct

- Work unit = one original translation unit (`.cpp`), placed under `src/` at
  its original relative path (`engine/client/library/...`).
- Seed from the lineage file when `source-matched`, then edit until it agrees
  with the target. Write from the target analysis when `divergent`.
- Types and layouts follow the target. Constructor offsets, vtable order and
  `sizeof` from allocation sites are the ground truth.
- Each reconstructed function sets `unit` in the registry and moves to
  `reconstructed` once the build passes.

## 5. Verify

Equivalence is shown with the cheapest test that is strong enough:

| Level | Test | Suits |
|---|---|---|
| S1 | Structural diff: compile the unit for Win32, then compare normalized call graph, constants and string refs with the target function. | Most logic. |
| S2 | Layout asserts: `static_assert(sizeof/offsetof)` against target-derived values. | Classes and messages. |
| R1 | Data-driven differential: feed the same IFF/TRE/datatable input to the target (hooked) and the reconstruction, then compare outputs. | Loaders and parsers. |
| R2 | Wire differential: replay captured Pre-CU server traffic and compare decoded messages and state changes. | Network and replication. |
| R3 | UI/runtime scenario: scripted scenario on both clients with state snapshots. | UI mediators, gameplay. |

Test definitions live in `verify/`. Captures and target hooks stay in the
vault.

## Build strategy

- First target: Win32 (x86) build of reconstructed units, linked into a
  harness. This keeps 32-bit runtime DLLs (`dpvs.dll`, `mss32.dll`, the
  rasterizer DLLs) and target-equal layouts usable.
- Toolchain: current MSVC (v143) Win32, CMake. STLport is replaced with the
  standard library. Container layout differences are absorbed at
  serialization boundaries, which the network and IFF formats already define.
- Integration path: grow reconstructed units until the harness becomes the
  client, swapping in lineage units only where they are `source-matched`.
- After full verification, an x64 port reuses the existing x64 work in
  Playable client restoration (separate).
