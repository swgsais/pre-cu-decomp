# Tools

| Tool | Does |
|---|---|
| `python/pe_inventory.py <exe>` | PE layout, imports, exports → `data/target/` |
| `python/rtti_inventory.py <exe>` | RTTI classes, vtables, slots, bases → `data/rtti/` |
| `python/source_crosswalk.py <lineage-src>` | Class → lineage definition → `data/crosswalk/` |
| `python/symbols.py seed\|check\|status [inv.tsv]` | Registry maintenance and metrics → `data/status.json` |
| `python/vtable_names.py <lineage-src> [--apply]` | Vtable slot naming from Release-preprocessed lineage layouts, with later-era virtual repair |
| `python/string_anchors.py <anchors.tsv> [--apply]` | Install-idiom naming and string validation |
| `python/merge_ghidra_names.py --ctor-dtor <tsv> --install <tsv>` | Merge Ghidra-derived ctor/dtor and install-idiom names |
| `python/compare_clients.py <sibling-repo> <label> [--hash-a --hash-b] [--transfer]` | Cross-client class diff, function pairing, name transfer |
| `python/core3_bridge.py <core3-tree.json> [--cu-classes <csv>]` | Client message classes joined to Core3 sources at the pinned commit |
| `python/import_anchors.py` | Merge hand-verified behavior anchors into the registry |
| `python/function_table.py <inventory.tsv> [<hashes.tsv>]` | Every function address, size, call counts, code hash -> `data/target/functions.csv` |
| `python/source_calls.py <lineage-src> <out.tsv>` | Lineage function definitions with ordered call sites (vault output) |
| `python/callgraph_names.py <source-calls.tsv> <call-graph.tsv> [--apply] [--validate]` | Name non-virtual functions by matching caller sets against lineage bodies |
| `python/string_names.py <source-calls.tsv> <function-strings.tsv> [--apply] [--validate]` | Name functions from string literals shared with exactly one lineage body |
| `python/layout_names.py <source-calls.tsv> [--apply] [--validate]` | Name functions between two named neighbours of the same lineage `.cpp` by source order |
| `python/static_init_names.py <static-init-functions.tsv> [--apply]` | Provisional role names for CRT dynamic-initializer stubs and helpers |
| `python/tu_witness.py <lineage-src> <function-strings.tsv> <out.tsv> [--validate]` | Place functions in a lineage translation unit from strings unique to one `.cpp` |
| `python/code_group_names.py [--apply]` | Provisional role names for groups of code-identical functions listed in `data/crosswalk/code_group_roles.csv` |
| `python/static_init_strings.py <exe> <static-init-functions.tsv> <out.tsv>` | String literals each static-initializer body refers to, read from the binary |
| `python/region_names.py <source-calls.tsv> <call-graph.tsv> <function-strings.tsv> [--apply] [--validate]` | Evidence matching restricted to the lineage library whose code surrounds the function |
| `python/static_objects.py <exe> <static-init-functions.tsv> <static-init-strings.tsv>` | Global objects with a static destructor: address, class, initializer strings -> `data/target/static_objects.csv` |
| `python/review_names.py <results.tsv>... [--apply]` | Merge names proposed by per-function body review, with uniqueness and source-order checks |
| `python/review_packets.py <source-calls.tsv> <decompiled-dir> <lineage-src> <out-dir> [<results-dir>]` | Per-source-file work packets for body review (address-ordered functions, remaining definitions) |
| `python/code_coverage.py <exe> <function-inventory.tsv> <out.tsv>` | Code-section runs outside every function body (input for `TriageUncoveredRuns.java`) |
| `python/definition_lines.py <source-calls.tsv> [--apply]` | Point rows at the out-of-line definition instead of a declaration line or header |
| `python/overload_lines.py <source-calls.tsv> [--apply]` | Pick the overload line by source order for rows named by name only |
| `mcp/server.py` | Stdio MCP reference server over the committed data |
| `python/recomp_plan.py <lineage-src>` | Translation-unit work queue, `recomp/units.cmake`, target identity header |
| `python/region_stage.py <nnn>...` | Precompute per-region digests (body, callers/callees, strings, neighbour lineages) for the region-review workers → `/tmp/qdecomp-staged/` |
| `python/region_progress.py [--pending]` | Region ledger: done vs pending vs needs-work (canonical + vault) |
| `python/region_prompt.py <nnn>` | Deterministic task prompt for a region (6-field rule, batched appends) |
| `python/region_collect.py <nnn>...` | Move checker-clean `review-out/` results to the canonical `review/` path, repairing dropped-empty-field (5→6 col) rows |
| `python/region_finalize.py [<nnn>...]` | Final sweep over the canonical path: repair 5-column rows, re-check, list complete vs needing work |
| `vault/qdecomp-review` | Two-node region-review driver: spawns opencode workers on the local Qwen instances, resumes partials, self-repairs format problems |
| `ghidra/*.java` | See `ghidra/README.md` |

Every tool that reads the target checks its SHA-256 against
`config/target.lock.json` first.
