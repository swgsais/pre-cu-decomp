# Code-similarity roles: measured, not applied

Date: 2026-11-27

`tools/python/similar_names.py` reduces each function to one token per
instruction (the mnemonic plus the operand kinds) and scores pairs by the
Jaccard index of their token 4-grams, found through MinHash LSH. An unnamed
function would take the role of its most similar named function, provided
every candidate within a margin of the best agrees on that role.

To measure accuracy, 4,000 named functions were hidden one at a time and each
was predicted from the rest:

| Minimum similarity | Predicted | Exact role | Same member name on another class | Different function | Unnamed functions given a role |
|---|---|---|---|---|---|
| 0.80 | 614 (15%) | 76.9% | 10.4% | 12.7% | 813 |
| 0.90 | 585 | 80.0% | 9.4% | 10.6% | 690 |
| 0.95 | 575 | 81.4% | 9.0% | 9.6% | 674 |

Raising the threshold barely helps. The errors come from functions whose
instruction sequences are identical but whose roles differ:

- getter versus setter
- `Profiler::enter` / `leave`
- `UdpConnectionMT::LastSend` / `LastReceive`
- `SwgCuiAuctionListPane::accept` / `reject`
- `_Locale_wchar_tolower` / `toupper`

Token shape cannot tell them apart. At about 10% wrong functions, even the
strict setting would put misleading roles on 67 of 674 names, so the pass was
**not applied**. The tool stays for `--validate`. These functions need what
body review uses instead: the constants, field offsets and callers that
differ between twins.
