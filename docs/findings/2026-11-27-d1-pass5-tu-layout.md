# 2026-11-27: D1 pass 5, translation-unit layout

Registry: **16,948 named functions** (was 13,369), 18.5% of 91,795 non-trivial
functions.

## Observation

The VC6 linker keeps each object file's functions together in the order the
compiler emitted them, which is the order of their definitions in the `.cpp`.
Among already named functions that map to one lineage file, address order and
line order agree for 98.9% of adjacent pairs (6,072 pairs in 840 files).

## Method

`tools/python/layout_names.py`, per lineage `.cpp` with two or more named
functions:

1. keep the longest run of anchors whose line numbers rise with address;
2. between two consecutive anchors, take the target functions between their
   addresses and the lineage definitions between their lines;
3. when both lists have the same length, pair them by position. A gap that
   contains a named function at the wrong position is skipped.

Evidence `tu-layout;gap=N`. Only gaps of one function are `strong`; larger
gaps are `tentative`.

The pass was alternated with the call-graph and string passes until all
stopped (five iterations): layout +3,036, call-graph +543.

## Validation

Every anchor with a neighbour on each side was hidden in turn and predicted
from its neighbours.

| | Tested | Exact | Precision |
|---|---|---|---|
| Before applying (13,369 rows) | 3,274 | 3,186 | 97.3% |
| After applying (16,948 rows) | 6,558 | 6,467 | 98.6% |

By gap size before applying: one function 1,983 / 1,983; two 418 / 441; three
260 / 287; four to nine 444 / 468; ten or more 81 / 95. The errors are gaps
where one lineage definition is absent from the 2005 build and one
compiler-generated function takes its place, shifting the rest. That is why
larger gaps are only `tentative`.

Cross-check: after the layout names were added, the call-graph hold-out
stayed at 99.2% (868 of 875), so the new anchors did not degrade it.

## Limits

- 1,884 gaps were skipped because the counts differ: functions added or
  removed between 2005 and the lineage tree, inlined statics, and
  compiler-generated functions. These need a tolerant alignment (sizes,
  callees, strings as tie-breakers).
- Functions before the first and after the last anchor of a file are not
  touched.
- Files with fewer than two anchors are not touched.

## Extension: evidence-scored alignment for unequal gaps and file edges

Registry after this extension: **20,212 named functions**, 22.0% of 91,795.

`layout_names.py --align` handles the gaps the positional rule skips, and up
to 12 functions before the first and after the last anchor of a file. Target
functions and lineage definitions are aligned in order (Needleman-Wunsch, free
skips on both sides). A pair may match only with positive evidence: each
named callee of the target function that the lineage body also calls scores
1, each shared string literal scores 2. A pair is accepted when it lies on
the best alignment and skipping it would score strictly less. Evidence
`tu-layout-aligned;score=N`; `strong` from score 4.

Order plus one shared callee is already discriminating: hold-out precision
with a minimum score of 1 is 99.6% (1,135 of 1,140) before applying and 99.7%
(1,892 of 1,897) after.

Alternating all passes to a fixed point (six iterations) added 3,264 rows:
aligned layout 2,091, positional layout 874, call-graph 299. Final hold-out
figures on the 20,212-row registry: positional layout 99.1% (8,703 of 8,783),
call-graph 99.0% (1,086 of 1,097).

## Correction: lineage sources limited to client code

Registry after the correction: **20,390 named functions**, 22.2% of 91,795.

An audit by lineage library found 24 rows matched to code that cannot be in
the 2005 client: editor applications (`UiBuilder`, `SwooshEditor`,
`NpcEditor`, `SwgGodClient`, `SwgClientSetup`), MFC/ATL, Qt and JUCE 8. Four
more rows sat at addresses below the image base, which are Ghidra's external
import stubs in the call graph, not functions.

- `source_calls.py` now reads only libraries, the `SwgClient` application and
  an allowlist of third-party libraries that existed in the client (`ui`,
  `dpvs`, `udplibrary`, `zlib`, `libjpeg`, `stlport453`, `pcre`, `libxml`,
  `soePlatform`, `platform`, `blat194`, `stationapi`, `ms_unicode`):
  49,670 definitions instead of 88,784.
- `callgraph_names.py` ignores callees below the image base.
- The 28 rows were deleted and every pass rerun on the cleaned source set.

Hold-out figures after the correction: aligned layout 99.7% (1,936 of 1,941),
positional layout 99.1% (8,880 of 8,962), call-graph 98.8% (1,112 of 1,125).

## Extension: translation-unit witnesses from strings

`tools/python/tu_witness.py` assigns a target function to a lineage `.cpp`
when it references a string literal that occurs in that one file and in no
other client source or header. 4,659 functions in 1,056 files are placed;
where the registry already knows the file, 97.8% agree (1,315 of 1,344). The
disagreements are message-name constants defined in one file and used from
another.

`layout_names.py --align --witness` aligns all definitions of a file over the
address range its witnesses span. With every anchor of a file hidden, it
re-predicts 4,952 anchors at 99.1% precision. On the current registry it adds
only 64 rows: almost every witnessed file already had anchors, and the
functions still unnamed there have no shared callee or string to match on.

## What is left unnamed

36,100 non-trivial functions. Their profile:

- 24,949 belong to groups with identical code (13,280 distinct code hashes):
  template instantiations and folded-identical helpers.
- 8,365 are code-identical to a function that already has an original name.
- 4,522 have no direct caller (reached through pointers or tables).
- Median size 66 bytes.

Next: name code-identical twins from their named counterpart, then match the
remaining groups against lineage templates.
