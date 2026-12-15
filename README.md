# pre-cu-decomp

Public reverse-engineering reference for `SwgClient_r 0.0.119.798`, the last
Pre-Combat-Upgrade Star Wars Galaxies client (April 2005 build).

This repository is a **reference project**: a function registry, class and
vtable tables, crosswalks, findings, Ghidra scripts, analysis tools and an MCP
server that exposes all of it to agents. It is a sanitized export of a private
working repository and is updated as that work progresses.

**What is not here:** no game binaries or data, no Ghidra databases, no
decompiler output, and no game source code. The reconstructed `src/` tree of
the working repository is derived from a later source lineage and is not
published. See [Local source (optional)](#local-source-optional).

| | |
|---|---|
| Target | `SwgClient_r.exe` `0.0.119.798`, build `20050408-18:00`, PE32 x86, image base `0x00400000` |
| SHA-256 | `58012E57CEBC499454812BA7ED96B1289DB01E520963B4FC364EDB41C322B2A8` |
| Lock | [`config/target.lock.json`](config/target.lock.json) |
| Agents | [`AGENTS.md`](AGENTS.md) |

## Status

Registry: [`symbols/functions.csv`](symbols/functions.csv), 161,123 functions.

| Status | Functions | Meaning |
|---|---|---|
| `named` | 132,551 | Name and evidence, body not yet tied to a source unit |
| `reconstructed` | 28,491 | Tied to a reconstructed unit that compiles |
| `source-matched` | 62 | Body matches the lineage source |
| `divergent` | 19 | Pre-CU behaves differently from the lineage |
| `verified` | 0 | Proven equivalent to the target binary |

Confidence: 29,159 confirmed, 107,636 strong, 24,328 tentative.
About 28% of non-trivial functions carry an original name; most of the rest
have structured provisional names (`pc_*`). Nothing is `verified` yet:
"reconstructed" means mapped and compiling, not proven equivalent.
Milestones are in [`docs/roadmap.md`](docs/roadmap.md).

## Layout

| Path | Holds |
|---|---|
| `symbols/functions.csv` | Canonical registry: `va,name,status,area,unit,lineage,evidence,confidence` |
| `data/target/` | Function inventory with sizes and address-independent code hashes, imports, exports, static objects, PE layout |
| `data/rtti/` | 2,600+ RTTI classes, bases, vtables and vtable slots |
| `data/crosswalk/` | Lineage crosswalk results, class-to-source map, vtable layout checks, rejected names |
| `data/recomp/` | Recompilation unit plan |
| `data/bridge/` | Client network messages mapped to server-side concepts |
| `docs/` | Methodology, naming rules, provenance, roadmap, findings per library |
| `tools/ghidra/` | Ghidra scripts: apply registry symbols, export inventories and call graphs, create missing functions |
| `tools/python/` | Registry checks, crosswalk and naming tools |
| `tools/mcp/server.py` | MCP server over the committed data (stdio, no dependencies) |
| `recomp/`, `verify/` | Hook DLL and harness sources, layout assertions, verification drivers |

## Use with an agent (MCP)

```sh
git clone https://github.com/swgsais/pre-cu-decomp.git
cd pre-cu-decomp
python tools/mcp/server.py        # stdio JSON-RPC; .mcp.json registers it
```

Tools: `decomp_status`, `lookup_address`, `search_symbols`, `get_class`,
`find_message`, `bridge_search`, `list_units`, `functions_by_hash`.

## Use with Ghidra or IDA

Bring your own copy of the target and check its SHA-256 first; every address
here is valid only for that binary. `tools/ghidra/ApplyRepoSymbols.java`
applies the registry names to a Ghidra program.

## Local source (optional)

The `unit` and `lineage` columns of the registry are paths relative to a
source tree (for example
`game/client/library/swgClientUserInterface/src/shared/page/SwgCuiAvatarSetupProf.cpp`).
If you have a compatible client source tree of your own, such as a SWGSource
checkout, link it at `src/` (ignored by git) and those paths resolve locally.
Details are in [`AGENTS.md`](AGENTS.md). Do not commit it.

## Ground rules

- Never commit binaries, game data (`.tre`, `.iff`), Ghidra or IDA databases,
  decompiler output, or source code from any lineage tree.
- Target beats lineage: later source is a seed, never proof.
- Run `python tools/python/symbols.py check` before committing registry edits.
