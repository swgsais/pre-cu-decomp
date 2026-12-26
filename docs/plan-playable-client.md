# Plan: playable client from this repository

Goal: a Win32 `SwgClient` built from `src/` that behaves like SwgClient_r 0.0.119.798
and connects to a pre-CU server (Core3 per `docs/plan-2026-12-03-post-d7.md`).

## Where we are (2026-12-07)

| Item | State |
|---|---|
| Registry rows | 161,123 |
| reconstructed | 28,491 (17.7%) |
| named only | 132,551 (about 113.8k of them provisional `pc_` role names: STL instances, library and compiler code) |
| units linked | 1,643, build 0 errors, 0 link warnings |
| verified | 0 (harness checks identity only) |
| D8b clientGame | 144 units, 1,552 named functions, 0 reconstructed |
| D8c app layer | 3 units, 0 reconstructed |

Third-party code (Miles, Bink, DirectX glue, etc.) may be seeded from the lineage tree
as needed, copied in-repo and listed in `data/recomp/lineage_headers.csv`
(state `vendored`/`seed`). Nothing may be referenced outside the repo at build time.

## Why "100%" is staged

A from-scratch rebuild of 161k functions is not one step. Each stage below produces a
runnable artifact so progress is measurable against the real client.

| Stage | Output | Gate |
|---|---|---|
| P0 | Build clean, commit, push | done |
| P1 verify | R1 harness: run original vs reconstructed on the same inputs; promote to `verified` | per-unit diff report, 0 mismatches |
| P2 hybrid | Loader + hook DLL: original exe with reconstructed functions detoured in, by registry VA | client reaches login screen with N functions replaced (**in progress**: launcher, hook DLL, safety classifier and per-library bisect done; login-screen gate not yet tested, no game data on this machine) |
| P3 splice | Exe linked from reconstructed objects plus original bytes for unreconstructed VAs (bytes read from the vault at build time, never committed) | runs a full session |
| P4 converge | Replace spliced bytes unit by unit (D8b, D8c, STL instances, library code) until none remain | 0 spliced bytes |

## Risks to resolve first

1. **Global state split.** A detoured function that touches a static/global reads the
   recompiled copy, not the original. Hook only functions without global access first;
   bind globals to original VAs for the rest.
   2026-12-26: rebuilt functions that are not hooked now jump to the original
   (`docs/findings/2026-12-26-reverse-detours.md`), so only the hooked function itself must be
   free of globals. Binding data symbols is still open.
2. **Layout drift.** Seeded lineage headers differ from target layouts (see
   `lineage_headers.csv` `seed` rows). S2 layout asserts are needed before hooking D4-D7.
3. **Compiler gap.** Target is an older MSVC with STLport; we build with v143. Behavior
   must match; byte identity is a non-goal.
4. **Data.** TRE/IFF game data is not in the repo; a test client needs a local copy.
5. **Servers.** Test against servers you operate or that permit custom clients.

## Hybrid client status (2026-12-07)

Tooling: `recomp/hooks/` (launcher, hook DLL), `tools/python/{gen_hooks,hook_safety,hook_bisect,hook_autodeny,hook_libs}.py`.
Hook selection runs against a real data set (local workspace outside the repo, never committed).
Gate: client args `-- -s ClientGame skipSplash=1 skipIntro=1`, `ui.log` >= 150 lines, 40 s without access
violation or Fatal, and a pixel-identical login dialog versus an unhooked baseline (`hook_visual.py`).
Every weaker gate gave a false pass; see `docs/findings/2026-12-07-hybrid-client-hook-gate.md`.

Result: **2,946 of 3,710 candidate hooks** (2,985 before R1 removed 39 hooks: 33 mismatching plus 6 more in classes with no R1 match) survive (`data/recomp/hook_allow.txt`, use as `SWGRECOMP_ALLOW`);
the client reaches the real login dialog with correct strings. Broken hooks: `hook_denylist.csv`.
Rendering libs clientParticle, clientGraphics, clientSkeletalAnimation, clientAudio stay denied.

`ui` root cause found: the seeded headers declare 7 virtuals the target lacks (GetPropertyGroups, GetCategories,
GetPropertiesInCategory, RenderText, WrapChildren, GetPreviousChild, GetNextChild). With `virtual` dropped
(85 declarations, 73 headers, applied in `src/`), UI classes passing the vtable layout check go 93 -> 173 of 177.
Hooking `ui` still has breaking members (UIPage and UICanvas members: data-member layout), so `ui` stays excluded.

Tools: `hook_libs.py`, `hook_funcs.py`, `hook_try.py`, `hook_visual.py` in `tools/python/`.
Run: `SWGRECOMP_CWD=<game dir> SWGRECOMP_RANGE=all SWGRECOMP_ALLOW=data/recomp/hook_allow.txt
swgrecomp_launcher.exe <game dir>\SWGEmu.exe -- -s ClientGame skipSplash=1 skipIntro=1`.

Gate limit: login dialog plus login to a local Core3 server up to the galaxy list (`hook_login_gate.py`), then the transition into avatar creation (`--advance`); 2,936 hooks pass all gates.
Not exercised: character creation and zone-in (need UI input; no mouse on this machine).

## Next work package

1. Gameplay gate: login to the local Core3 server works (docs/dev-server-core3-docker.md); remaining: character select and zone-in.
2. `ui` data-member layout (UIPage/UIWidget/UICanvas), plus `UIDeformerRotate`/`UIDeformerWave` (38 vs 37 slots).
   The 7 dropped virtuals are recorded in `data/recomp/header_divergences.csv`.
3. P1: R1 differential harness (`r1_run.py`, `SWGRECOMP_R1=1`) works: `sharedMath` 126 match / 0 mismatch / 0 crash on synthetic inputs.
   Whole allow list run: 1,518 match, 356 mismatch (global or pointer-chasing classes; triage queue), 885 inconclusive.
   Next: re-test the class deny list, add real-input fixtures, then promote to `verified`.
