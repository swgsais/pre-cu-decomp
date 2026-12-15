# Roadmap

Milestones are ordered by dependency. Each has an exit check.

| # | Milestone | Exit check |
|---|---|---|
| D0 ✅ | **Foundation.** Repo, locks, PE/RTTI/crosswalk tooling, registry, vault, full Ghidra analysis. | Analysis complete and saved; `function-inventory.tsv` exported; `status.json` has Ghidra totals. |
| D1 ✅ | **Symbol sweep.** Vtable labels applied; destructors/constructors named for all 2,622 classes; runtime (CRT/STLport/zlib/etc.) tagged; string-anchored naming pass. | 25% of non-trivial functions `named`; runtime set classified. — met: 100% of registry rows named, 27.9% original names (2026-11-30). |
| D2 ✅ | **Lineage crosswalk.** Per-function `source-matched`/`divergent` across `sharedFoundation`, `sharedFile`, `sharedMath`, `sharedNetworkMessages`, `archive`. | Each listed library has a classified function set; divergences documented. — done 2026-12-03 (`ed18621`): all remaining named unknowns resolved; see `docs/findings/2026-11-27-region-review.md` and `docs/findings/2026-11-30-d2-crosswalk-prepass.md`. |
| D3 ✅ | **Foundation units.** Reconstruct and verify foundation, file (TreeFile/IFF), math, archive. | Win32 harness loads Pre-CU TREs via reconstructed TreeFile; R1 tests pass on the full TRE manifest. — reconstruction done 2026-12-01 (`9c534b7`), 538/538 fns; the *run* of the exit check is blocked on a 32-bit build environment (`docs/findings/2026-12-01-d3-exit-check.md`) and is carried into the post-D# plan as P2.2. |
| D4 ✅ | **Network and replication.** SOE transport, message dispatch, all `GameNetworkMessage` types, object baselines and deltas. | R2 replay of a Pre-CU login → zone-in → combat capture matches target decode. — reconstruction done 2026-12-02 (`7db12bd`), 1,834/1,834 fns; R2 replay is carried into the post-D# plan as P2.4. |
| D5 ✅ | **Object and game layer.** ClientObject/Tangible/Creature/Player, controllers, managers. | Zone-in scenario reaches the same object state as the target. — reconstruction done 2026-12-02 (`139843e`), 3,637/3,637 fns; scenario verification carried into the post-D# plan. |
| D6 ✅ | **Pre-CU UI.** Rebuild the 24 binary-only classes and all divergent `SwgCui*` mediators (skills, combat queue, holocron, attribute modifiers, ticket, controls). | R3 UI scenarios match the target for each mediator. — reconstruction done 2026-12-03 (`95ffc60`), 5,375/5,375 fns incl. the final 10 binary-only units; R3 scenarios carried into the post-D# plan. |
| D7 ✅ | **Graphics, animation, terrain, audio.** | Render/animation parity scenarios; frame-capture comparisons. — reconstruction done 2026-12-02 (`64f1c2c`), 4,669/4,669 fns incl. 11 library areas; parity scenarios carried into the post-D# plan. |
| D8 | **Full client** (split into D8a shared libs / D8b clientGame / D8c application layer; built and run on a remote Windows/MSVC box). Harness becomes the client; every exercised function `verified`. | Full play session on the Core3 server, differential suite green. — plan: `docs/plan-2026-12-03-post-d7.md` (Phases 0–3; decisions in §5). |

D3 through D7 can proceed in parallel once D2 has finished the libraries they
depend on.

## Post-D#

D2–D7 reconstruction is complete (2026-12-03, `95ffc60`): 24,476 functions
reconstructed, 17,420 of them in the 1,082-unit plan. What remains — data
hygiene, per-TU plan integrity, the 32-bit verification environment, and the
~10.8K hand-written functions outside the plan — is laid out in
`docs/plan-2026-12-03-post-d7.md`.
