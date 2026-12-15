# D8a sharedFractal reconciliation — 2026-12-06

## Scope

sharedFractal area: 42 actionable rows (all `named`) across 2 lineage files —
MultiFractal.cpp 38, MultiFractalReaderWriter.cpp 4.
PREFIX `engine/shared/library/sharedFractal/`. Both files seeded raw from the
working lineage; 0 unresolved relative includes.

## Method

Proven D8a workflow: 2 subagent batches (22 + 20 fns), body-review of
decompiled targets against `src/engine/shared/library/sharedFractal/src/shared/*`.
42/42 VAs covered exactly once.

## Result

| | count |
|---|---|
| worklist | 42 |
| **promoted (MATCH)** | **42** |
| DIVERGENT | 0 |

**Clean sweep — zero divergences.**

`recomp_plan.py` regenerated; `symbols.py check` → **161123 rows, 0 errors**.
sharedFractal D8a units: 2 → 0.

## Notable confirmations

- Float constants decode exactly (0x3c23d70a=0.01f, 0x40800000=4.0f,
  0x3f333333=0.7f).
- The seed negation in `init` (`*in_ECX = -(int)param_1`) is the documented
  `RandomGenerator::setSeed` convention (RandomGenerator.h:212) — inlined
  setSeed, not a divergence.
- `setCombinationRule` function-pointer targets align with the _1/_2
  combination-function VAs in batch 1 (6e50/7240, 6ee0/72e0, 6f60/7370,
  6fe0/7400, 7090/74c0).
- Member offsets consistent across all functions: scaleX+4 … combFn_2+0x40,
  cacheX+0x2574, cache+0x257C.
- MultiFractalReaderWriter TAG expansions verified: 0x4D465243=MFRC,
  0x30303031=0001, 0x30303030=0000, 0x44415441=DATA; save() writes all 13
  fields in exact lineage order; load_0000 omits offset, load_0001 includes it.
- `FloatsEqual` ±1e-5 flag-packing and merged useSin tails are compiler
  artifacts, semantically identical.

## Verification

- 42/42 VAs covered; 42 promoted, 0 missing unit files.
- `symbols.py check` → 161123 rows, 0 errors.