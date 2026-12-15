# Readiness: what this repository can do today

Status as of 2026-12-04 (`data/status.json` is authoritative).

## Summary

| Goal | Ready? | Notes |
|---|---|---|
| Serve as an RE reference over MCP | **Yes** | `tools/mcp/server.py` with no dependencies; `.mcp.json` registers it. Serves every function address, all RTTI, the registry, crosswalks and bridges. |
| Rebuild the full analysis from scratch | **Yes, with your own binary** | Supply `SwgClient_r.exe` 0.0.119.798 (hash-checked) and Ghidra 12. The pipeline in `AGENTS.md` regenerates the database and re-applies every committed name. |
| Hold every function address | **Yes** | `data/target/functions.csv`: 165,365 functions (157,368 non-trivial) with size, call counts and code hash. Includes 65,018 static-initializer functions a default analysis misses (`docs/findings/2026-11-27-static-initializers.md`). |
| Name every function | **Yes: 100% named** | All 161,122 registry rows carry a name; 43,862 (27.9% of non-trivial) have the original qualified name, the rest are provisional `pc_` role names. |
| Per-function lineage classification | **Yes (D2 scope)** | All five foundation libraries classified: 1,086 `source-matched`, 199 `divergent` (D2 done 2026-12-03). |
| Recompile the client | **Partially** | D3–D7 done (2026-12-03, `95ffc60`): **24,476 functions reconstructed** across the 1,082-unit plan (16,053/16,053 plan fns), syntax-verified with `g++ -m32 -fsyntax-only`. Nothing has been *executed* yet — the D3 R1 TRE-load is blocked on a 32-bit build environment (post-D# plan P2.1/P2.2), and the full Win32 build/run happens on a remote Windows/MSVC box (D8). |

## What is in the repository

| Asset | File | Coverage |
|---|---|---|
| Target identity | `config/target.lock.json` | complete |
| PE layout, imports, exports | `data/target/` | complete (356 imports, 78 exports) |
| Every function address | `data/target/functions.csv` | complete for the current analysis |
| RTTI classes, vtables, slots, bases | `data/rtti/` | complete (2,622 / 3,116 / 28,959 / 4,508) |
| Class → SWGSource lineage | `data/crosswalk/class_source.csv` | 2,277 source-known, 220 nested, 73 runtime-library, 40 ambiguous, 24 binary-only |
| Function names with evidence | `symbols/functions.csv` | 161,122 (100% named; 27.9% original names; 24,476 reconstructed) |
| Core3 / SWGSource bridges | `data/bridge/`, `docs/bridge/` | 257 message classes, 15 behavior anchors, concept and combat field maps |
| Recompilation scaffold and queue | `recomp/`, `data/recomp/units.csv` | 1,082 units planned, 16,053/16,053 plan fns reconstructed (D3–D7) |
| Differential verification | `verify/` | S2 layout asserts (sharedFoundation, sharedFile); R1 TRE-load defined, not yet run |

## What you must supply

| Input | Why it is not in the repo |
|---|---|
| `SwgClient_r.exe` 0.0.119.798 (SHA-256 `58012E57…22B2A8`) | Proprietary binary; never redistributed |
| Ghidra 12.0 + JDK 21+ | Analysis and decompilation |
| SWGSource client lineage `src/` tree | Seed for naming and reconstruction; not vendored |
| Pre-CU TRE data set | Runtime testing of a recompiled client (D3+) |
| VS 2022 Build Tools (v143, Win32), CMake | Recompilation (remote Windows box for D8) |
| 32-bit Linux dev packages (`libc6-dev-i386`, `lib32gcc-14-dev`, `libstdc++-14-dev:i386`) | S1/S2/R1 verification on this rig (post-D# plan P2.1) |

## Road to "decompile + recompile from this repo"

| Milestone | Result | Gap today |
|---|---|---|
| D1 symbol sweep | ≥25% named, runtime library classified | **Done.** 100% of registry rows named (27.9% original names); full two-node region-review run merged (154/154 regions). |
| D2 lineage crosswalk | every function `source-matched` or `divergent` | **Done 2026-12-03** (`ed18621`): all remaining named unknowns resolved; see `docs/findings/2026-11-27-region-review.md` and `docs/findings/2026-11-30-d2-crosswalk-prepass.md`. |
| D3 foundation units | reconstructed TreeFile/IFF/math/archive loading real TREs | **Reconstruction done 2026-12-01** (`9c534b7`), 538/538 fns. The *run* (R1 TRE-load) is blocked on the 32-bit environment → post-D# plan P2.1/P2.2. |
| D4–D7 | network, objects, Pre-CU UI, graphics/animation/terrain/audio | **Reconstruction done 2026-12-02/03** (`7db12bd`, `139843e`, `64f1c2c`, `95ffc60`), 16,053/16,053 plan fns. Runtime verification (R2 replay, R3 UI scenarios) → post-D# plan P2.3/P2.4. |
| D8 | full client recompiled and verified | **Split** into D8a (shared libs) / D8b (clientGame) / D8c (application layer), each ending in a clean remote-Win32 build; ~10,816 hand-written functions outside the plan still need units (post-D# plan P1). `GodClientData.cpp` (2,090 fns) out of scope for now. |

Each milestone's exit check is in `docs/roadmap.md`.
