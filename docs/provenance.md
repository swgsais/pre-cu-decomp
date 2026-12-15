# Provenance and input policy

## Inputs

| Input | Location | Committed? |
|---|---|---|
| Target executable | `<decomp-vault>/inputs/` | Never. Hash in `config/target.lock.json`. |
| Ghidra project | `<decomp-vault>/ghidra/projects/pre-cu-decomp-119-798` | Never. |
| Decompiler output, inventories, logs | `<decomp-vault>/raw-exports/` | Never in bulk. Aggregates only (`data/status.json`). |
| Generated PE/RTTI/crosswalk tables | `data/` | Yes. Reproducible from the target with committed tools. |
| Lineage source tree | `config/base.lock.json` | Not vendored. Single units may be copied into `src/` as a seed and must then be reconciled. |
| Pre-CU TRE data | Runtime install | Never. Manifest hashes are kept with the internal evidence set. |

## Reconstructed source

`src/` holds source written for this project, either seeded from a lineage
unit or reconstructed from target analysis. Each file starts with a header:

```cpp
// pre-cu-decomp
// unit:    engine/client/library/clientGame/src/shared/object/ClientObject.cpp
// target:  SwgClient_r 0.0.119.798 (58012E57...)
// seed:    lineage f82a52e <path>   | none (reconstructed from target)
// status:  see symbols/functions.csv (unit column)
```

Raw decompiler output is never pasted in as-is. Reconstruction means readable,
typed, named code that a reviewer can check against the registry evidence.

## Pre-commit checklist

- [ ] `git status` contains no `.exe/.dll/.pdb/.tre/.iff/.gpr/.rep/.dmp`
      (`.gitignore` enforces this, but check anyway).
- [ ] `python tools/python/symbols.py check` passes.
- [ ] No machine-specific absolute paths. Use `<decomp-vault>` and
      `<lineage-src>` placeholders.
