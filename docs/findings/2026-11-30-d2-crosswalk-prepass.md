# D2 lineage crosswalk: structural pre-pass + two-node LLM review

Date: 2026-11-30

D2 (docs/roadmap.md) asks for a per-function `source-matched` / `divergent`
classification across the five foundation libraries: sharedFoundation,
sharedFile, sharedMath, sharedNetworkMessages and archive. The 154-region
review had named ~all of these functions, but the registry rows were still
`named`, not promoted. This pass classifies them.

## Scope

4,498 registry rows carry a `lineage` pointer into one of the five libraries.
All were `named`. After this pass:

| Final status | Count | How decided |
|---|---|---|
| `source-matched` | 3,026 | pre-pass 2,054 + LLM 972 |
| `divergent` | 744 | pre-pass 509 + LLM 235 |
| `named` (unclassified) | 728 | LLM `unknown` — not promoted |

84% of the D2 function set is now classified; the 728 `unknown` rows are the
genuinely ambiguous ones (mostly header-only lineage with no body to compare,
and macro-generated network-message code) and stay `named` rather than being
guessed.

## The pre-pass (`tools/python/d2_crosswalk.py`)

A CPU-only structural comparison, no Ghidra, no binary read. For each D2 row
it compares the target against its lineage seed (the `lineage` path:line, or —
for the 1,488 rows whose pointer is a `.h` declaration — the unique same-named
definition elsewhere in the tree) on:

- **region-review verdict** — the 154-region run already judged 556 of these
  `match-strong`;
- **string overlap** — target string literals vs the seed's (≥50% of the seed's
  strings present);
- **name agreement + target-side evidence** — the registry name equals the
  seed name (exact or template-stripped, never leaf-only) *and* the name was
  derived from the target's own body/strings/exports (`body-review`,
  `string-*`, `export`, `callgraph-lineage`, …), i.e. two independent signals
  agree. Contradicted when the seed carries strings the target lacks.
- **compiler-generated** — `deleting_destructor` / `operator new|delete` with
  no source definition are `divergent`.

Auto-decisions: 2,054 `source-matched` (1,498 name+target-evidence, 556
rv-match-strong) + 509 `divergent` (all compiler-generated). The rest (1,935)
went to the LLM pass. Spot-checks of the auto set against the decompiled C and
the lineage source (e.g. `TreeFile::install`, `TreeFile::addSearchTree`,
`Quaternion::getComplexConjugate`, `AutoDeltaVariable::clearDelta`) all
confirmed.

## The LLM pass (`tools/python/d2_llm_review.py`)

The 1,935 ambiguous functions were split across the two local Qwen3.8-27B
nodes (:8000, :8001), 20 functions per request. Each request gives the model
the target's decompiled C body and the lineage definition (with a fallback
that locates out-of-class template definitions and sibling-`.cpp` bodies, so
header-declared methods are compared against real code) and asks for
`source-matched` / `divergent` / `unknown` plus a one-clause evidence note.
Results stream to `data/crosswalk/d2_llm_results.tsv` (resumable). A first
pass left 103 rows unparsed (the model replied but not in the exact line
format); `--retry-unparsed` re-ran those in batches of five with a stricter
prompt and a lenient fallback parser, recovering 101. Final verdicts: 972
`source-matched`, 235 `divergent`, 728 `unknown` (2 still unparsed). The
model is conservative — it refuses to claim a match from position when the
lineage body is absent, and spot-checks across all five libraries
(`Line2d::set` with its 1e-05 epsilon, `Record::~Record` loop-delete,
`packDelta` vtable slots, `removeAllSearches`) confirmed.

## Applying (`tools/python/d2_apply.py`)

Promotes `named` rows in the five libraries per the table above, appending
`d2-crosswalk:prepass` / `d2-crosswalk:llm` to `evidence` (original evidence
preserved). `symbols.py check`: 161,122 rows, 0 errors. `data/status.json` and
`data/recomp/` regenerated.

## What this does and does not do

- It classifies, it does not verify. `source-matched` means "the lineage
  function is identified as the same routine and its signature and control
  flow agree" (docs/function-status.md) — the minimum evidence for that
  status, not a byte-level proof. Reconstruction (D3+) still seeds from the
  lineage only where `source-matched` and edits until the target agrees.
- The 728 `unknown` are the honest remainder: header-only lineage, macro
  expansions, and bodies the model could not decide. They are candidates for a
  targeted body-by-body pass (the region-review method) if D3 needs them.
- `divergent` includes the 509 compiler-generated `deleting_destructor` /
  `operator new|delete` bodies, which have no source definition to match.

## Files

| File | Role |
|---|---|
| `tools/python/d2_crosswalk.py` | structural pre-pass; writes `d2_prepass.tsv`, `d2_ambiguous.tsv`, `d2_summary.json` |
| `tools/python/d2_llm_review.py` | two-node LLM review of the ambiguous set; writes `d2_llm_results.tsv` |
| `tools/python/d2_apply.py` | promotes the registry; `--dry-run` to preview |
| `data/crosswalk/d2_*.tsv` / `.json` | the classification data (committed) |
