# Review methods

These are the instructions given to reviewers (people or agents) who name
functions by reading their bodies. They encode the lessons of the review
rounds in `docs/findings/`. Reviewers write result files into the data
repository's `work/` tree, and the tools in `tools/python/` merge them into
`symbols/functions.csv`.

| Method | For | Reviewer input (data repo) | Merge |
|---|---|---|---|
| [body-review.md](body-review.md) | Engine functions inside one lineage `.cpp` file's address range | `work/packets/NNNN.json` from `review_packets.py` | `review_names.py` (`--audit` first) |
| [region-review.md](region-review.md) | Unnamed engine functions by address region (files with too few anchors for a packet) | `work/region/region-NN.json` | `review_names.py` |
| [crt-review.md](crt-review.md) | The statically linked VC6 C runtime (no `libcmt.lib` available) | `work/crt/crt-NN.json` | `crt_names.py` |
| [stlport-review.md](stlport-review.md) | STLport 4.5.3 library objects and template instances | `work/stl/stl-NN.json` | `crt_names.py --kind=stl` |

Rules that every method shares:

- Confirm runs of near-identical functions from a constant, field offset,
  vtable slot, return-pop size or caller, not from position alone.
- MSVC 6 places overloaded virtuals in its vftables in reverse declaration
  order.
- A definition that exists only in the fork, and not in upstream
  client-tools, cannot be in the 2005 binary.
- Small names from automatic passes are the most often wrong. The usual
  causes are inlined STLport fragments and inline wrappers that lend their
  name to the function they call.
- A name that review rejects goes into `data/crosswalk/rejected_names.csv`,
  and no automatic pass may set it again.
- A Ghidra entry that is only a piece of another function goes into
  `data/target/function_start_fixes.csv`, which
  `tools/ghidra/ApplyFunctionStartFixes.java` applies.

The paths in these instructions (`<decomp-vault>`,
`<lineage-src>`, `<lineage-upstream-src>`)
are the rig's `<decomp-vault>`, `<lineage-src>` and `<lineage-upstream-src>`.
