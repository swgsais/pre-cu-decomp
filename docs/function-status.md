# Function status ladder

Each row in `symbols/functions.csv` has exactly one status.

| Status | Meaning | Minimum evidence |
|---|---|---|
| `unmapped` | Function exists in the target, no semantic identity yet. | Ghidra function or confirmed entry. |
| `named` | Identity is known: a qualified name or a provisional `pc_` name. | One strong signal: export, RTTI vtable slot + lineage method order, unique string xref, or debug string naming the function. |
| `library` | Function of an outside library (libxml2, STLport runtime, C runtime, zlib, PCRE) that the original linked in unchanged. Nothing to reconstruct: linking the same library version gives the same code. | Byte signature against the library, a reviewed runtime name, or a place between two such functions. The `area` column names the library. |
| `source-matched` | A lineage function is identified as the same routine, and its signature and control flow agree with the target. | `lineage` path:line + structural agreement (calls, constants, strings, branches). |
| `divergent` | The lineage counterpart differs, or none exists. The function must be reconstructed from the binary alone. | Documented difference, or no counterpart (Pre-CU-only). |
| `reconstructed` | Source exists in `src/` (`unit` column) and compiles. | Unit path + build passes. |
| `verified` | The reconstruction is shown equivalent to the target. | Static check and/or runtime differential test recorded in `verify/`. |

Allowed transitions:

```text
unmapped -> named -> source-matched -> reconstructed -> verified
                  \-> divergent ------/
```

A verified row may drop back to `reconstructed` when a later finding
contradicts it. Record why in the evidence column.

## Confidence

- `confirmed`: directly backed by target bytes, export/RTTI data, or a
  passing test.
- `strong`: several consistent indicators, one indirect step left.
- `tentative`: plausible; needs targeted evidence before promotion.

## What counts as a function

Thunks, compiler-generated `__ehhandler` stubs, and bodies of 8 bytes or less
are counted separately and never block coverage metrics. Ghidra may split or
miss functions with unusual prologues. Create a missing function only when two
independent signals agree, such as a vtable slot plus a coherent prologue, or
direct calls plus a clean return.
