# 2026-11-27: D1 pass 3, call-graph naming against lineage bodies

Registry: **10,316 named functions** (was 9,786), 11.2% of 91,795 non-trivial
functions. 530 new rows, evidence `callgraph-lineage;callers=N`: 249 strong
(three or more callers, unanimous), 281 tentative.

This is the first pass that names **non-virtual** functions without a string
anchor.

## Method

Two inputs, both in the vault:

- `source-calls.tsv` (`tools/python/source_calls.py`): a lexical extraction of
  58,448 out-of-line function definitions from the lineage tree with their
  ordered call sites.
- `call-graph.tsv` (`tools/ghidra/ExportCallGraph.java`): ordered direct
  callees of every function in the target.

`tools/python/callgraph_names.py` matches caller sets. For an unnamed callee
X, A(X) is the set of already named functions (with exactly one lineage
definition) that call X directly. For a lineage function N, B(N) is the set of
those callers whose lineage body calls N. X is named N when

- A and B share at least 2 callers and the overlap covers at least 80% of A;
- N is the only best candidate for X and X the only best callee for N;
- overlap / union of the two sets is at least 0.5;
- the call multiplicity agrees in at least half of the shared callers;
- no address already holds N.

Accepted names join the caller pool and the pass repeats until it adds
nothing (5 rounds: 389, 125, 13, 3, 1).

An earlier variant aligned ordered call lists positionally. It found almost
nothing (29 names), because inlined accessors, STL calls and virtual calls
make the lineage list and the binary list differ in length for 79% of
callers. Set matching does not depend on order or length.

## Validation

Hold-out: 1,040 registry names with a lineage definition (a random fifth) were
hidden and the pass rerun without them. It predicted names for 16 of the
hidden addresses; all 16 were exactly right. The sample is small, so the rows
with two callers stay `tentative`.

## Limits

- Only 3,347 named functions have both a single lineage definition and direct
  callees, so the caller pool is the bottleneck. Every new naming pass widens
  it; rerun this pass after each one.
- Overloaded free functions get the shared name without a signature
  (`Archive::get`).
- Conversion operators are skipped (no registry spelling).

## Reproducibility note

The full Ghidra 12.0 analysis was rerun from scratch on a second machine
(Linux, 64 GB heap, 5,618 s). `function_table.py` regenerated
`data/target/functions.csv` with no differences: 96,873 functions, same sizes
and code hashes.

## Extension: single callers and the reverse direction

Registry after this extension: **11,849 named functions**, 12.9% of 91,795.

Two relaxations were measured with the same hold-out before being applied:

| Variant | Hidden names predicted | Exact | Precision |
|---|---|---|---|
| Callee from caller set, one caller allowed (`CG_MIN_CALLERS=1`) | 126 | 125 | 99.2% |
| Caller from callee set, two shared callees (`--callers`, `CG_MIN_CALLEES=2`) | 61 | 61 | 100% |
| Both, rerun on the final registry | 512 | 507 | 99.0% |

The reverse direction names an unnamed caller X from K(X), the registry names
it calls. X is named N when at least two names of K(X) are called by N's
lineage body, they cover 80% of K(X) and at least 30% of N's own call set, and
the match is the only best one in both directions. Evidence is
`callgraph-lineage;callees=N`.

The two directions were alternated until neither added more than a handful
(six iterations, 1,533 rows). Rows from a single caller, or with a non-unanimous
vote, are `tentative`.

Known error class from the hold-out: an implicit destructor call of a
temporary can be taken for the explicit call next to it
(`ObjControllerMessage::~ObjControllerMessage` predicted as
`ClientController::sendControllerMessage`). Decompile-check tentative rows
before reconstructing from them.

## Correction: names on instantiated container code

Cross-checking names against code hashes exposed one error class. Fifteen
rows from the call-graph and layout passes named a function whose code is
shared by 117 to 936 other functions of 53 to 498 bytes
(`CuiMessageBox::CuiManagerHelper::destroyMessageBox`: 936 twins, 106 bytes).
A body repeated that often is a template or inline instantiation (STLport
vector and string helpers), not the lineage function it was matched to.

- The 15 rows were removed (list kept in the vault,
  `raw-exports/generic-code-suspects.tsv`).
- `symbols.generic_code()` defines the guard: code shared by 50 or more
  functions of at least 48 bytes. The call-graph and layout passes no longer
  name such a function.
- A first, wider rule (5 or more twins, 32 or more bytes) was wrong and was
  reverted before commit: trivial destructors and families of near-identical
  setters legitimately share code.

The hold-out precision figures did not expose this, because a hidden name is
only ever one of the correct ones. Twin counts are an independent check and
should be rerun after every pass.
