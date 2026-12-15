# Agent guide

Instructions for AI agents working with this repository. Read this file,
then `README.md`, `docs/methodology.md`, `docs/naming.md` and
`docs/function-status.md`.

## What this repository is

A public reference for reverse engineering `SwgClient_r 0.0.119.798`
(SHA-256 `58012E57…22B2A8`, `config/target.lock.json`). It holds data
generated from the binary and the research built on it. It does not hold the
binary, game data, Ghidra databases, decompiler output, or source code.

## Start here

1. Register the MCP server: `.mcp.json` runs `python tools/mcp/server.py`.
   Prefer its tools over grepping large CSVs:
   - `decomp_status`: counts and target identity
   - `lookup_address`: any VA to function, name, evidence, vtable refs
   - `search_symbols`: names by substring or regex
   - `get_class`: RTTI class, vtables, bases, lineage definition
   - `functions_by_hash`: find functions by code hash
   - `list_units`, `find_message`, `bridge_search`
2. For raw data: `symbols/functions.csv` (registry), `data/target/functions.csv`
   (sizes, callers, callees, code hash), `data/rtti/*.csv`.
3. Findings per library are in `docs/findings/`. Read the relevant one before
   drawing conclusions about an area.

## Reading the registry

`va,name,status,area,unit,lineage,evidence,confidence`

- `status`: `named` < `source-matched` / `divergent` < `reconstructed` < `verified`.
- `confidence`: `confirmed` | `strong` | `tentative`. Treat `tentative` as a lead.
- `unit` / `lineage`: paths into a source tree, with line numbers for lineage.
- `evidence`: how the row was established (vtable, string, call graph, hash...).
- `pc_*` names are structured provisional names, not original symbols.

## Local source (optional)

The repository ships no source. If the user has a compatible client source
tree available locally, such as a SWGSource checkout or another restoration
of the same codebase, it can be linked in so `unit` and `lineage` paths
resolve:

```sh
# Linux / macOS
ln -s /path/to/source/src src
# Windows (no admin needed)
mklink /J src C:\path\to\source\src
```

- `src/` is in `.gitignore`. Never commit it, and never copy source text into
  docs, data or commits.
- Tools that take a `<lineage-src>` or `<lineage-root>` argument (for example
  `tools/python/materialize_headers.py`, `source_crosswalk.py`) can point at it.
- Lineage source is later code. Use it to understand the target, never as
  proof of what the 2005 binary does. Confirm against the binary.

## Working with the binary

- Every address is valid only for the locked binary. Check the SHA-256 before
  using any address. Never bypass the hash check in the tools.
- Ghidra: `tools/ghidra/ApplyRepoSymbols.java` applies registry names.
- IDA: use registry VAs directly (image base `0x00400000`).

## Rules

1. Never commit executables, DLLs, PDBs, `.tre`/`.iff`, Ghidra/IDA databases,
   memory dumps, packet captures, decompiler output or source code.
2. Evidence per row: every registry change needs an `evidence` tag and an
   honest `confidence`. Never promote a guess.
3. Target beats lineage. Differences from the lineage are recorded as
   `divergent`.
4. No machine-specific paths. Use placeholders: `<lineage-src>`, `<repo>`.
5. Run `python tools/python/symbols.py check` before committing; it must
   report 0 errors.

## Updates

This repository is regenerated from a private working repository by a
sanitizing export. Changes made here directly may be overwritten; open an
issue or pull request against the data and docs, and it will be merged
upstream.
