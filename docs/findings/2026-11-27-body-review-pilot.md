# 2026-11-27: per-function body review, pilot

## Method

For three lineage files (`ZoneMapObject.cpp`, `CuiCombatManager.cpp`,
`Sound2.cpp`) a reviewer read the decompiled body of every unnamed function
inside the file's address range and compared it with the file's remaining
definitions: callees, strings, constants, parameters, control flow, and its
position between named neighbours. `tools/python/review_names.py` merges the
result and accepts a match only when the address is unnamed, the definition
(name and line) is not held elsewhere, and its line lies between the lines of
the nearest named neighbours.

## Result

41 unnamed functions: 37 matched with several independent features, 3 have no
source counterpart, 1 unknown. All 37 pass the source-order check and are in
the registry as `body-review;match-strong`.

Two of the three "no counterpart" functions are real 2005-only engine
functions (`0x008C7E20`, `0x008C7EF0`: they hash the command names `duel` and
`peace` and enqueue them), not compiler helpers.

## It also found wrong names

While reading, the reviewer noticed five existing rows that were wrong. They
are corrected:

| Address | Was | Is | Source of the wrong name |
|---|---|---|---|
| `0x008C74A0` | `Listener::Listener` | `CuiCombatManager::install` | aligned layout, score 1 |
| `0x008C7910` | `CuiCombatManager::install` | 2005-only callback, no counterpart (row removed) | aligned layout, score 1 |
| `0x008C93E0` | `sendFakeCombatSpam` | destructor of a temporary (row removed); the real one is `0x008C9020` | positional layout, gap of one |
| `0x008C8400` | `isCombatCommand` line 1230 | the `basic_string` overload, line 1273 | call-graph, one caller |
| `0x00576710` | `isObjectInGroup` line 385 | the other overload, line 398 | call-graph, one caller |

These files hold about 120 names from the heuristic passes, and the reviewer
was not auditing them, so **at least 4% of the heuristic names here were
wrong** (2.5% a different function, the rest the wrong overload). The
hold-out figures of about 99% for those passes overstate their accuracy: a
hold-out can only hide names the same methods already agree on.

Two causes stand out:

- **Overloads.** The passes identify a definition by name, so one overload
  takes the name and line and hides the others.
- **In-class definitions.** Member functions defined inside a class body in
  the `.cpp` are emitted where they are first used, not at their source
  line, so source order does not hold around them.

## Consequences

- `tentative` rows from `tu-layout`, `tu-layout-aligned` and
  `callgraph-lineage` need the same body review before anything is
  reconstructed from them.
- Body review works where the table-join passes have nothing to match on. 392
  files have unnamed functions between named neighbours; 366 of them, with
  2,336 functions, are small enough to review this way. The pilot cost about
  3,000 model tokens per function.

## Second round: 16 files, 208 functions, with an audit

Four reviewers took four files each and, besides the unnamed functions, were
asked to check the existing names they read.

| | Count |
|---|---|
| Unnamed functions reviewed | 208 |
| Matched with several independent features | 181 |
| Matched weakly | 1 |
| No source counterpart (compiler-generated, inline, 2005-only) | 26 |
| Accepted by `review_names.py` | 174 |
| Held back by the source-order check | 8 |

### Measured error rate of the earlier names

454 existing names with a source line were checked (roughly a quarter read in
full, the rest compared from signature, callees, strings and offsets).

| Problem | Count | Share |
|---|---|---|
| Wrong function, or code with no source counterpart | 9 | 2.0% |
| Right name, wrong overload or a declaration line | 12 | 2.6% |
| Any | 21 | 4.6% |

All 21 are corrected (`body-review;correction:…`, old name kept as `was:`).
Three more wrong names without a line were found and fixed.

### Error patterns

- **One-slot shift.** In `InputMap.cpp` a small constructor had been
  classified as an STL helper, so the next three names each sat one function
  too early and the last landed on a deleting destructor. A provisional
  role name on a short function can hide a real source function and shift
  its neighbours.
- **Overload pairs.** For const and non-const pairs with identical bodies the
  automatic passes give the first overload's line to whichever function they
  name.
- **Declaration lines.** For classes declared inside a `.cpp`, some rows
  carried the line of the in-class declaration instead of the definition.
- **Inlining.** A name can land on the next call when the real callee was
  inlined at that site.

### Gaps in the review packets

Reviewers reported functions inside the ranges that were missing from the
packets: bodies of eight bytes or less are a separate kind in the function
table and were left out, and short functions holding a provisional role name
were shown as already named. Several of those are real source functions
(getters, setters, per-class `operator new`). The packets need both before
the next round.

### Cost

About 645,000 model tokens for the four reviewers: roughly 3,100 per unnamed
function, audit included.

## Third round: 8 files, 219 functions

The packets now include bodies of eight bytes or less and functions that only
held a provisional role name, plus six functions of margin on each side.
`review_names.py` lets a reviewed original name replace a provisional one.

| | Count |
|---|---|
| Functions reviewed | 219 |
| Matched (83 strong, 1 weak) | 84 |
| No source counterpart | 135 |
| Accepted | 76 |
| Held back (source order 5, name not unique 2, no registry spelling 2) | 8 |

The share without a counterpart is much higher than in round two because
these larger files carry many STL instantiations, compiler-generated
destructors and atexit thunks, and because two of them diverge strongly from
the later source:

- `GroundEnvironment` was not a singleton in 2005. `getInstance`,
  `destroyInstance`, `updateFactionCelestials`, `cleanUpFactionCelestials`
  and others do not exist in the binary; the constructor took the terrain
  appearance and day-cycle time.
- `CuiSkillManager.cpp` has a 2005-only "selected skill / profession /
  surrender" interface, and later functions such as `getSkillTemplate` or
  `triggerSkillEffects` have no 2005 body. Automatic names there are
  unreliable.

### Audit, cumulative

| | Round 2 | Round 3 | Total |
|---|---|---|---|
| Existing names checked | 454 | 150 | 604 |
| Wrong function or no counterpart | 9 | 6 | 15 (2.5%) |
| Wrong overload or declaration line | 12 | 5 | 17 (2.8%) |
| Any | 21 | 11 | 32 (5.3%) |

All are corrected. The recurring overload error: where a thin wrapper and a
large body share a name, the automatic passes gave the first overload's line
to whichever one they found.

### Cost

Round three used about 482,000 model tokens: 2,200 per function reviewed,
6,300 per accepted name. 317 registry rows now carry `body-review` evidence.

## Fourth round: 20 smaller files, 200 functions

Packets come from `tools/python/review_packets.py`; reviewers follow one
shared instruction file in the vault (`work/REVIEW_INSTRUCTIONS.md`).

| | Count |
|---|---|
| Functions reviewed | 200 |
| Matched (97 strong, 2 weak) | 99 |
| No source counterpart | 101 |
| Accepted | 95 |
| Held back (no registry spelling 2, source order 1, other 1) | 4 |

About half of the unnamed entries are now margin functions of neighbouring
files, header inlines and compiler helpers, so the match share per packet is
lower than in round two even though the files themselves match well.

Findings from this round:

- **Thunk overrides.** A function that is only `jmp <base method>` decompiles
  as the base method and was given the base-class name
  (`UIEffector::SetProperty` on what is `UIDeformer::SetProperty`). Other
  forwarding overrides probably share this.
- **Handler shift in `SwgCuiGroup.cpp`.** The constructor's transceiver
  connections show that the `onMembersChanged` / `onMemberAdded` /
  `onMemberRemoved` names were each one handler off. Corrected.
- **`operator new`, `operator delete`, `operator =`** have no registry
  spelling (whitespace is only allowed inside template arguments), so two
  reviewed matches could not be stored. The naming rule needs a decision.

### Audit, cumulative after four rounds

| | Total |
|---|---|
| Existing names checked | 814 |
| Wrong function or no counterpart | 18 (2.2%) |
| Wrong overload or declaration line | 18 (2.2%) |
| Any | 36 (4.4%) |

414 registry rows now carry `body-review` evidence. Round four used about
558,000 model tokens (2,800 per function reviewed, 5,900 per accepted name).

## Fifth round: 24 files, 262 functions, and a systematic fault

| | Count |
|---|---|
| Functions reviewed | 262 |
| Matched (150 strong, 12 weak) | 162 |
| No source counterpart | 100 |
| Accepted | 144 |
| Held back (name not unique 10, no registry spelling 7, source order 1) | 18 |

### Audit: one-slot shifts

226 existing names were checked and 31 were wrong, 29 of them a different
function. Almost all came from two causes.

**1. A deleting destructor counted as a source function.** In
`SwgCuiSurvey.cpp`, `AffectorShader.cpp` and `UIRectangleStyle.cpp` the
positional layout pass (`tu-layout;gap=9` and similar) had paired a gap of N
target functions with N lineage definitions. The gap contained one
compiler-generated scalar deleting destructor, and one lineage definition did
not exist in 2005, so the counts matched by accident and every name after the
destructor sat one function too early.

**2. A definition that does not exist in 2005.** `GetPropertyGroups` and
`GetStaticPropertyGroups` in the UI library are later-era. In every reviewed
class the 2005 slot holds `GetLinkPropertyNames`, and the phantom definition
pushed neighbouring names off by one.

### Fix at the source, not row by row

- `layout_names.py` now removes compiler-generated deleting destructors and
  their adjustor thunks from the source-order sequence: every function whose
  code equals that of a known `X::deleting_destructor` or of a reviewed
  deleting-destructor role.
- `data/crosswalk/absent_definitions.csv` lists lineage definitions known not
  to exist in 2005; `callgraph_names.load_source` (used by every pass) drops
  them. The 31 heuristic rows carrying those two names were removed.
- All 4,052 positional rows with a gap of two or more were deleted and the
  passes rerun from the corrected anchors. 3,734 came back with the same
  name, **112 came back with a different name and 206 did not come back**:
  318 rows (7.8%) that the old derivation had wrong or could not support.

### Audit, cumulative after five rounds

| | Total |
|---|---|
| Existing names checked | 1,040 |
| Wrong function or no counterpart | 47 (4.5%) |
| Wrong overload or declaration line | 20 (1.9%) |
| Any | 67 (6.4%) |

The files of round five were chosen for size, not for suspected errors, so
this is a fair sample of the heuristic names as they stood before the fix.
586 registry rows now carry `body-review` evidence. Round five used about
595,000 model tokens.

## Sixth round: 23 files, 262 functions

| | Count |
|---|---|
| Functions reviewed | 262 |
| Matched (141 strong, 2 weak) | 143 |
| No source counterpart | 119 |
| Accepted | 138 |
| Held back (name not unique 4, source order 1) | 5 |

Audit: 288 existing names checked, **6 wrong (2.1%)**: 3 a different function,
3 the wrong overload. This is the first round after the positional layout
names were re-derived without deleting destructors; rounds two to five ran at
6.4%. The files differ from round to round, so the drop is an indication, not
a controlled comparison.

Registry rule change: the allocation operators keep their one space
(`Class::operator new`, `Class::operator delete`); other operators are
written without spaces. `symbols.has_bad_space` implements it and
`docs/naming.md` records it. Six earlier reviewed matches that had been held
back are now stored.

Recurring observations worth acting on later:

- File-static functions inside `…Namespace` blocks are missing from the
  packets' definition lists (the extractor does not see them as definitions
  of the file); reviewers match them from the source directly.
- Names taken from `ExitChain` strings (`XNamespace::install`,
  `XNamespace::remove`) are often the class's own `X::install` / `X::remove`.
- Several 2005 bodies correspond to what the later source split out as
  `_legacyAffect`; they are named `affect`, the 2005 virtual.

734 registry rows now carry `body-review` evidence. Round six used about
593,000 model tokens.

## Follow-up: free functions in the definition set

Reviewers kept matching file-static functions that the packets did not list.
The cause was in `source_calls.py`: outside a class body it only accepted
definitions with a qualified name, so file-static functions and functions
inside `namespace X { … }` blocks were never extracted. It now accepts an
unqualified definition when a return type precedes the name (which keeps
macro invocations with a brace body out). 3,954 definitions were added
(53,624 in total), none lost.

Rerunning the automatic passes on the larger set added 526 names: string
matching 54, aligned layout 213, positional layout 129, call-graph 130.

## Seventh round: 24 files, 277 functions

| | Count |
|---|---|
| Functions reviewed | 277 |
| Matched (149 strong, 4 weak) | 153 |
| No source counterpart | 124 |
| Accepted | 147 |
| Held back (name not unique) | 6 |

Audit: 325 existing names checked, 9 wrong (2.8%): 5 a different function, 4
the wrong overload or a declaration line.

New observations:

- **One- and two-instruction functions are still missing from the function
  table.** Bare `ret` stubs and accessors such as `fld [ecx+0x30] ; ret`
  (`CockpitCamera::CameraDampener::getTimeWindow`) are not functions in the
  database, so the name of the next definition lands one slot early. The
  orphan pass only created functions in runs of 16 bytes or more.
- **A wrong provisional role.** `pc_misc_empty` at `0x004294F0` decompiles to
  a bare return but is a 48-byte x87-only inline
  (`Vector::magnitudeBetweenSquared`); the decompiler drops bodies that only
  touch the FPU stack. The role is withdrawn. Other float-only helpers may
  look empty in the same way.
- **Identical template instantiations.** Two pixel-trait instantiations in
  `ImageManipulation.cpp` each match the same three definitions; a registry
  row per name and line cannot hold both, so those six stay unnamed.

888 registry rows now carry `body-review` evidence. Audit after seven rounds:
1,653 names checked, 82 wrong (5.0%); the two rounds since the layout fix ran
at 2.1% and 2.8%.

## Eighth round: 20 files, 263 functions

| | Count |
|---|---|
| Functions reviewed | 263 |
| Matched (136 strong, 6 weak) | 142 |
| No source counterpart or unknown | 121 |
| Accepted | 136 |
| Held back (source order) | 6 |

Audit: 327 existing names checked, 19 flagged (5.8%): 5 a different function,
14 the right name on a declaration line or the wrong overload.

### Declaration lines fixed at the source

Most of those 14 were one issue. Rows named from vtables record where the
virtual is *declared* (a line in the class body, or the header), and
constructor/destructor rows record no lineage at all. The layout passes use
lineage lines as anchors, so these were wrong or missing anchors.

`tools/python/definition_lines.py` sets the lineage to the single
out-of-line `.cpp` definition where a name has exactly one: 2,041 rows gained
a lineage, 2,208 moved from the header to the `.cpp`, 46 moved from a
declaration line to the definition. With the corrected anchors the positional
hold-out is 99.7% (12,499 of 12,540).

1,043 registry rows now carry `body-review` evidence. Audit after eight
rounds: 1,980 names checked, 101 wrong (5.1%).

## Ninth round: 23 files, 269 functions

Three of the four reviewers stopped at a model usage limit without output and
were rerun on another model with the same packets and instructions.

| | Count |
|---|---|
| Functions reviewed | 269 |
| Matched (114 strong, 5 weak) | 119 |
| No source counterpart | 150 |
| Accepted | 115 |
| Held back (source order) | 4 |

Audit: 277 existing names checked, 12 wrong (4.3%), all a different function
or code with no counterpart.

`definition_lines.py` now also moves a row whose lineage names another file
to the `.cpp` that surrounds it in the binary, when that file defines the
same name once. Nested helper classes such as `LocalShaderPrimitive` exist in
many files, and several had been attached to the wrong one: 69 rows moved.

1,162 registry rows now carry `body-review` evidence. Audit after nine
rounds: 2,257 names checked, 113 wrong (5.0%).

## Tenth round: 16 files, 256 functions

| | Count |
|---|---|
| Functions reviewed | 256 |
| Matched (143 strong, 7 weak) | 150 |
| No source counterpart | 106 |
| Accepted | 147 |

Audit: 313 existing names checked, 18 wrong (5.8%): 9 a different function,
9 the wrong overload. One case was a whole shifted run: in
`SetupSwgSharedNetworkMessages.cpp` the pack/unpack handler names were each
on the wrong function, confirmed from the `registerControllerMessageHandler`
pairs in `install`.

Nested `LocalShaderPrimitive` classes of many appearance classes had been
attached to `FullGeometrySkeletalAppearanceBatchRenderer.cpp`. Rows whose
outer class has its own `.cpp` that defines the name are now moved there:
164 rows.

1,309 registry rows now carry `body-review` evidence. Audit after ten rounds:
2,570 names checked, 131 wrong (5.1%).

## Eleventh round: 18 files, 276 functions

| | Count |
|---|---|
| Functions reviewed | 276 |
| Matched (157 strong, 15 weak) | 172 |
| No source counterpart or unknown | 104 |
| Accepted | 167 |

Audit: 266 existing names checked, 10 wrong (3.8%). One correction named a
definition in a neighbouring file (`FilterBitmap::load_0000` in `Filter.cpp`,
inside the `BitmapGroup.cpp` range); `review_names.py --audit` now stores the
file that actually defines the corrected name.

Reviewers again reported callbacks that exist only as addresses pushed by a
constructor (option getters, message handlers). A triage of uncovered code
runs with function creation (`TriageUncoveredRuns.java … create`) added 236
functions and `CreateOrphanFunctions.java` 3 more; the function table is now
165,365 (157,368 non-trivial).

1,493 registry rows now carry `body-review` evidence. Audit after eleven
rounds: 2,836 names checked, 141 wrong (5.0%).

## Twelfth round: 18 files, 274 functions

| | Count |
|---|---|
| Functions reviewed | 274 |
| Matched (154 strong, 15 weak) | 169 |
| No source counterpart | 105 |
| Accepted | 168 |

Audit: 293 existing names checked, 22 wrong (7.5%), 16 of them a declaration
line or the wrong overload. Twelve were the in-class declaration lines of
map-entry getters in `SharedSaddleManager.cpp`, a file whose 2005 code still
lived in `SaddleManager.cpp`.

1,667 registry rows now carry `body-review` evidence. Audit after twelve
rounds: 3,129 names checked, 163 wrong (5.2%).

## Thirteenth round: 16 files, 274 functions

| | Count |
|---|---|
| Functions reviewed | 274 |
| Matched (134 strong, 18 weak) | 152 |
| No source counterpart | 122 |
| Accepted | 136 (+3 on re-merge) |

Audit: 369 existing names checked, 9 wrong (2.4%).

Recurring error: when a small class constructor defined inside a class body is
inlined into its only caller, the caller (usually `X::install`) was given the
inlined class's name (`XNamespace::Listener::Listener`). Two such rows were
corrected in this round; four more candidates remain and need a body check.

A memory-block-manager macro emits a plain and a placement `operator new` at
the same source line; `review_names.py` now accepts that name twice.

Audit after thirteen rounds: 3,498 names checked, 172 wrong (4.9%).

## Fourteenth round: 15 files, 274 functions

| | Count |
|---|---|
| Functions reviewed | 274 |
| Matched (145 strong, 10 weak) | 155 |
| No source counterpart | 119 |
| Accepted | 153 |

Audit: 318 existing names checked, 11 wrong (3.5%), 8 of them the wrong
overload.

### Overload lines fixed at the source

The most frequent remaining audit finding was a right name on the wrong
overload's line. Cause: `callgraph_names.py --apply` stored
`defs[name][0]`, the first definition with the name. It now stores only the
file for an overloaded name, and `tools/python/overload_lines.py` chooses the
line by source order: the one overload whose line lies between the nearest
anchored neighbours. Applied to the existing rows: 7 lines corrected, 62
confirmed, 210 removed as ambiguous (name and file kept). Positional
hold-out afterwards: 99.7% (13,194 of 13,236).

2,000 registry rows now carry `body-review` evidence. Audit after fourteen
rounds: 3,816 names checked, 183 wrong (4.8%).

## Fifteenth round: 16 files, 281 functions

| | Count |
|---|---|
| Functions reviewed | 281 |
| Matched (145 strong, 25 weak) | 170 |
| No source counterpart | 111 |
| Accepted | 168 |

Audit: 278 existing names checked, 11 wrong (4.0%). Two files had shifted
runs again: `CommandParser.cpp` (each name on a neighbour or callee along the
call chain) and `Intersect3d.cpp` (the sphere-line intersectors one slot off,
confirmed from their callers).

### A limit of the code-group roles

The code hash used for code-identical groups is address-independent, so it
also ignores **which function a call goes to**. A group of single-call
forwarders therefore mixes wrappers around different callees. One reviewed
role, `operator_new_forwarder` ("forwards its size to operator new"), is only
true for members that actually call `operator new` (`0x00AC15C0`): the 18
members that call something else were removed. Roles that describe only the
shape (deleting destructors, rb-tree helpers by node size) are unaffected;
any future role that depends on the callee must be checked against the call
graph.

Audit after fifteen rounds: 4,094 names checked, 194 wrong (4.7%).

## Sixteenth round: 17 files, 282 functions

| | Count |
|---|---|
| Functions reviewed | 282 |
| Matched (158 strong, 13 weak) | 171 |
| No source counterpart | 111 |
| Accepted | 168 |

Audit: 227 existing names checked, 8 wrong (3.5%).

`source_calls.py` now records the line that holds a definition's name.
Before, it recorded where the statement began, which for in-class members
was the preceding `public:` label, one line too early. Re-extraction moved 55
definitions; registry lineages were remapped to the new numbering.

2,345 registry rows now carry `body-review` evidence. Audit after sixteen
rounds: 4,321 names checked, 202 wrong (4.7%).

## Seventeenth round: 20 files, 285 functions

| | Count |
|---|---|
| Functions reviewed | 285 |
| Matched (114 strong, 5 weak) | 119 |
| No source counterpart or unknown | 166 |
| Accepted | 114 |

Audit: 282 existing names checked, 7 wrong (2.5%).

Reviewers repeatedly found `XNamespace::install` / `XNamespace::remove` on
functions that are `X::install` / `X::remove`: the install-idiom pass takes
the name from the `InstallTimer` / `ExitChain` string. Where the lineage
defines only the class version, those rows were renamed (18); where it also
defines a namespace version they were left alone (59).

Audit after seventeen rounds: 4,603 names checked, 209 wrong (4.5%).

Fourth batch of round seventeen merged afterwards: 24 names, 5 of 73 audited
names corrected. It also showed the callee problem of code-group roles a
second time (`mbm_operator_delete` on a function that calls a search cache).
Both memory-block-manager operator roles are now checked against the call
graph: 206 + 192 members call `MemoryBlockManager::allocate` / `free` and
keep the role, 17 that do not were removed.

## Eighteenth round: 29 files, 268 functions

| | Count |
|---|---|
| Functions reviewed | 268 |
| Matched (131 strong, 21 weak) | 152 |
| No source counterpart | 116 |
| Accepted | 136 |

Audit: 355 existing names checked, 7 wrong (2.0%), all a different function,
and all in two kinds of shifted run: `ExitChain.cpp` and `DebugFlags.cpp`,
where a file-static helper sits next to a member emitted out of source order.

Audit after eighteen rounds: 4,958 names checked, 221 wrong (4.5%).

## Nineteenth round: 19 files, 273 functions

| | Count |
|---|---|
| Functions reviewed | 273 |
| Matched (111 strong, 8 weak) | 119 |
| No source counterpart | 154 |
| Accepted | 129 |

Audit: 250 existing names checked, 3 wrong (1.2%), the lowest rate so far.
The share of reviewed functions without a source counterpart keeps rising
(56% this round): the files left are dominated by STL instantiations,
compiler helpers and functions of neighbouring files.

Audit after nineteen rounds: 5,208 names checked, 224 wrong (4.3%).

## Twentieth round: 23 files, 272 functions

| | Count |
|---|---|
| Functions reviewed | 272 |
| Matched (89 strong, 5 weak) | 94 |
| No source counterpart or unknown | 178 |
| Accepted | 88 |

Audit: 321 existing names checked, 6 wrong (1.9%). Two of the corrections
point into a neighbouring file (`InputMap_Shifts.cpp` code at the start of the
`InputMap_SparseMap.cpp` range), which `review_names.py` now handles.

The yield has fallen to about a third of the reviewed functions: two thirds of
what remains between named neighbours has no lineage counterpart. Reviewers
can now also fill in the missing line of a correctly named row
(`missing-line`), which several rounds reported but could not record.

Audit after twenty rounds: 5,529 names checked, 230 wrong (4.2%).

## Twenty-first round: 25 files, 274 functions

| | Count |
|---|---|
| Functions reviewed | 274 |
| Matched (146 strong, 27 weak) | 173 |
| No source counterpart or unknown | 101 |
| Accepted | 160 |

Audit: 354 existing names checked, 5 wrong (1.4%); 38 correctly named rows
got their missing overload line (`missing-line`).

The definition extractor still drops the nested-class part of the name of
some in-class members of nested classes (`SwgCuiOptBase::revert` for
`SwgCuiOptBase::SliderData::revert`); reviewers use the full name, which
`review_names.py` accepts when the source-order check passes.

Audit after twenty-one rounds: 5,883 names checked, 235 wrong (4.0%).

## Twenty-second round: 10 files, 279 functions

| | Count |
|---|---|
| Functions reviewed | 279 |
| Matched (162 strong, 14 weak) | 176 |
| No source counterpart or unknown | 103 |
| Accepted | 157 (+152 on re-merge, see below) |

Audit: 232 existing names checked, 8 wrong (3.4%); 14 missing lines filled.

### Strong matches out of source order

The source-order check had rejected 116 strong body matches across all
rounds: in-class members, memory-block-manager macro functions and
file-statics that the compiler emits away from their source line. Reviewers
confirmed these from the body, not from position. They are now kept with
confidence `tentative` and evidence
`body-review;match-strong;out-of-source-order`; weak matches out of order are
still rejected. Re-merging all earlier results added 152 such rows. The
positional hold-out is unchanged at 99.7%, because these rows are not used as
anchors by the layout pass when they break the order.

Audit after twenty-two rounds: 6,115 names checked, 243 wrong (4.0%).

## Twenty-third round: 12 files, 283 functions

| | Count |
|---|---|
| Functions reviewed | 283 |
| Matched (133 strong, 10 weak) | 143 |
| No source counterpart | 140 |
| Accepted | 141 |

Audit: 240 existing names checked, 14 wrong (5.8%). Seven were a run of
chat-bubble flag accessors shifted by one group, identified from the flag bit
each one tests; one wrong name (`commandFuncOpenCloseWings` on
`ClientWaypointObject::requestWaypoint`) had spread into the decompiled
callers.

Audit after twenty-three rounds: 6,355 names checked, 257 wrong (4.0%).

## Twenty-fourth round: 27 files, 270 functions

| | Count |
|---|---|
| Functions reviewed | 270 |
| Matched (149 strong, 8 weak) | 157 |
| No source counterpart | 113 |
| Accepted | 157 |

Audit: 373 existing names checked, 16 wrong (4.3%); 26 missing lines filled.
Reviewers were asked to confirm every member of a run of near-identical small
functions from a distinguishing constant, offset, return-pop size or caller.

One reviewer traced two wrong `PlayerObject::questHas*` names to their callee:
`PlayerQuestData::isTaskActive` / `isTaskCompleted` (sharedGame) were shifted
by one definition by the callee-set pass, and the caller names inherited the
shift. Both callees were corrected from their bodies (`m_activeTasks` at +0xa,
`m_completedTasks` at +0xc). A callee-set name is only as good as the names it
was matched from; body review of the callee breaks the chain.

Audit after twenty-four rounds: 6,728 names checked, 273 wrong (4.1%).

## Twenty-fifth round: 12 files, 259 functions

| | Count |
|---|---|
| Functions reviewed | 259 |
| Matched (122 strong, 18 weak) | 140 |
| No source counterpart | 119 |
| Accepted | 145 |

Audit: 257 existing names checked, 5 wrong (1.9%); 8 missing lines filled.
Sixteen `ConfigSharedCollision` draw-flag accessors are `tentative`: the 2005
build has eight draw flags where the source has nine and nothing calls them,
so the names assume the missing flag is the last one (`drawCreatureLengths`).

Audit after twenty-five rounds: 6,985 names checked, 278 wrong (4.0%).

## Twenty-sixth round: 20 files, 263 functions

| | Count |
|---|---|
| Functions reviewed | 263 |
| Matched (111 strong, 5 weak) | 116 |
| No source counterpart | 147 |
| Accepted | 116 |

Audit: 344 existing names checked, 10 wrong (2.9%); 11 missing lines filled.
Over half of the reviewed functions have no source counterpart: 2005-only
code (datatable-driven quest lists in QuestJournalManager, six collision-flag
parameter triples in SharedObjectTemplate) and inline helpers.

### Duplicate template-destructor names demoted

The constructor/destructor pass named any destructor whose only vtable store
is a `Watcher<T>` vtable `Watcher<T>::~Watcher`. VC6 keeps one COMDAT per
template instance, so a name that occurs at several addresses cannot be right
everywhere: those are destructors of classes that hold a `Watcher<T>` member
and have no vtable of their own (two were confirmed as
`PlayerMusicManager::ParticleSystem::~ParticleSystem` and
`PlayerMusicManager::Musician::~Musician`). The 19 repeated names (11 of them
`Watcher<Object>::~Watcher`) are now provisional
`pc_unk_dtor_with_watcher_member_<VA>`; the 11 single-instance names stay
tentative.

Audit after twenty-six rounds: 7,329 names checked, 288 wrong (3.9%).

## Twenty-seventh round: 26 files, 273 functions

| | Count |
|---|---|
| Functions reviewed | 273 |
| Matched (81 strong, 5 weak) | 86 |
| No source counterpart | 187 |
| Accepted | 86 |

Audit: 365 existing names checked, 3 wrong (0.8%); 6 missing lines filled.
The smaller files left are mostly margin code from neighbouring files, STL
and Transceiver instances, compiler-generated helpers and 2005-only code, so
two thirds of each round now has no source counterpart. Identical-body
overloads were split by vtable slot (MSVC reverse order for overloaded
virtuals) or by const/non-const caller.

Audit after twenty-seven rounds: 7,694 names checked, 291 wrong (3.8%).

## Twenty-eighth round: 36 files, 265 functions

| | Count |
|---|---|
| Functions reviewed | 265 |
| Matched (87 strong, 2 weak) | 89 |
| No source counterpart | 176 |
| Accepted | 89 |

Audit: 402 existing names checked, 7 wrong (1.7%); 17 missing lines filled.
One more same-class setter pair was swapped (`UIVolumePage::SetCellSize` /
`SetCellPadding`), identified from the member offset each writes.

Audit after twenty-eight rounds: 8,096 names checked, 298 wrong (3.7%).

## Twenty-ninth round: 37 files, 282 functions

| | Count |
|---|---|
| Functions reviewed | 282 |
| Matched (74 strong, 1 weak) | 75 |
| No source counterpart | 207 |
| Accepted | 75 |

Audit: 514 existing names checked, 4 wrong (0.8%); 11 missing lines filled.

Two systematic fixes came out of this round:

- Six `rtti-slot` names in sharedSwitcher (`SwitcherTemplate::create` and the
  five `Delta*SwitcherTemplate::create`) sat on the classes' scalar deleting
  destructors (call `~X`, free when `flags & 1`); they are now
  `X::deleting_destructor`. A scan of all 3,950 `rtti-slot` names for that
  body shape found no others.
- The 334-member code group `pc_messagedispatch_transceiver_ctor_*` is the
  `MessageDispatch::Transceiver<...>` destructor (stores the vftable, then
  disconnects and erases every connection); the role and the names are now
  `transceiver_dtor`.

Reviewers also found member-function callbacks that Ghidra never made
functions: 9-16 byte bodies referenced only as `connect` member-pointer
immediates (`SwgCuiAuctionListBase::onRetrieveRequested` and three siblings at
0x00E66370-0x00E663A0, `SwgCuiSpaceGroupLaunch::onMemberAdded` /
`onMemberRemoved` at 0x00DFFB40 / 0x00DFFB50). They are below the orphan pass's
16-byte minimum.

Audit after twenty-nine rounds: 8,610 names checked, 302 wrong (3.5%).

## Upstream client-tools as a second lineage

The lineage tree is a fork of SWG-Source/client-tools, and its history holds
upstream HEAD `9494510` and the 2015 initial commit. Extracting definitions
from upstream (worktree `<lineage-upstream>`) gave 48,092
definitions, against 48,604 in the fork.

- **Upstream-only definitions: 141.** These are code the fork rewrote or
  removed, mostly `TreeFile_SearchNode.cpp` (50), `LfgDataTable.cpp` (36) and
  `SwgCuiCharacterSheet.cpp` (10).
- **Fork-only definitions: 653.** These are the fork's own additions.
- **Line shifts: 7,561** shared definitions sit at different lines in the
  two trees.

Registry lineage lines stay relative to the fork. Upstream is consulted for
the 141 definitions the fork lacks.

## Thirtieth round: 19 files, 265 functions

| | Count |
|---|---|
| Functions reviewed | 265 |
| Matched (72 strong, 3 weak) | 75 |
| No source counterpart | 190 |
| Accepted | 75 |

Audit: 200 existing names checked, 2 wrong (1.0%); 7 missing lines filled.

One wrong name was `InputScheme::resolveInputMapDevices`, a function the
fork added in its 2026 SDL input work, which cannot be in a 2005 binary.
Comparing the registry with the upstream extraction turned up 43 names
whose (name, file) exists only in the fork: 31 in files upstream lacks
entirely (fork rewrites, for example `SwgCuiStatMigration.cpp` and
`SwgCuiCombatQueue.cpp`) and 12 in files that upstream has. These are listed
in the vault at `work/fork-only-names.tsv` and are being audited separately.

### Rejected names stay rejected

When a reviewer removed a wrong name, nothing recorded the verdict. A later
`tu-layout` or `callgraph` run could then put the same name back at the same
address. Twelve such names had come back, among them
`commandFuncExamineCharacterSheet` at 0x00489300, which was removed in round
25.

`review_names.py --audit` now writes every `(va, name)` it removes or replaces
to `data/crosswalk/rejected_names.csv`, and `symbols.save()` drops a row that
repeats a rejected pair. Only evidence that outranks a review verdict may
repeat one: `body-review`, `manual`, `lib-signature` or `export`. The list was
backfilled from every audit file so far, giving 234 pairs.

`deleting_destructor` rows are kept off the list. Their audit rows objected to
a stray line, not to the idiom name.

Ten rows were dropped. The other two of the twelve were those
`deleting_destructor` rows.

## Thirty-first round: 18 files, 215 functions

| | Count |
|---|---|
| Functions reviewed | 215 |
| Matched (61 strong, 6 weak) | 67 |
| No source counterpart | 148 |
| Accepted | 65 |

Audit: 164 existing names checked, 2 wrong (1.2%); 7 missing lines filled.
None of the reviewed names came from a fork-only definition. Two release
`debugDump`-style names had been put on STL helpers next to a function the
release build compiles to a bare `ret`.

### Audit of names from fork-only definitions

An agent checked all 43 fork-only names and 2 suspect helpers against the
function bodies, reading the fork and upstream trees side by side. That made
45 checked. 28 were kept, 7 corrected, 9 removed (the corrections and removals
are recorded as rejections), and 1 address no longer had the name.

- **Kept.** Classes the fork rewrote to mirror 2005 classes keep their names.
  `SwgCuiStatMigration` and `SwgCuiCombatQueue` both have 2005 RTTI, and their
  constructors, activate/deactivate and handlers match. `ntohl` and `htonl`
  are in upstream `ByteOrder.cpp` as well; only the fork's version uses
  intrinsics.
- **Removed.** Classes the fork invented are always wrong. `SwgCuiSkills` has
  no 2005 RTTI, only the `SwgCuiSkills2*` family, so its three names were
  removed. New methods added to upstream files are also weak.
- **Corrected.** Four `callgraph-lineage` names with a single caller were
  inlined STLport templates:
  - `ntohs`, now `_STL::__copy`
  - `CreatureObject::getLocalizedGcwRankString`, now
    `_STL::basic_string::_M_range_initialize`
  - `TreeFile::copySearchNodes`, an `_Rb_tree::_M_find`
  - `AttachmentKey::AttachmentKey`, another `_Rb_tree::_M_find`

  Three others were real engine functions under the wrong name:
  `ClientProceduralTerrainAppearance::ShaderCache::alter`,
  `Cui::MenuInfoTypes::executeCommandForMenu` and
  `SwgCuiQuestJournal::updateQuestTree`.

### Error rate of weakly supported call-graph names

There are 1,037 tentative `callgraph-lineage` names that rest on one agreeing
caller, and 975 that rest on two. A random sample of 50 from each was checked
against the function bodies:

| Support | Sample | Correct | Wrong function | No counterpart | Error |
|---|---|---|---|---|---|
| 1 caller | 50 | 46 | 3 | 1 | 8% |
| 2 callers | 50 | 47 | 3 (one is a wrong STL overload) | 0 | 6% |

Every error was a tiny body (2-30 instructions). There were three failure
modes:

- the caller's call to the source function was inlined, so the name went to
  the helper that call left behind (`install` -> `registerMe`, a message
  constructor -> `findController`);
- an inlined STLport fragment (`vector::_M_set`, `_Construct` from
  `push_back`) took the name of an inline accessor the caller also uses;
- two callers that call several functions of one class cannot tell those
  callees apart.

Names backed by larger, distinctive bodies were all correct. The rate is close
to the overall audit rate (3.5-4%), so these names stay `tentative`; the
seven errors found are corrected. Body review of a weak name's callee or
caller catches the rest.

## Thirty-second round: 29 files, 267 functions

| | Count |
|---|---|
| Functions reviewed | 267 |
| Matched (103 strong, 3 weak) | 106 |
| No source counterpart | 161 |
| Accepted | 107 |

Audit: 402 existing names checked, 10 wrong (2.5%); 12 missing lines filled.

**Inlined template installs.** A reviewer found that
`SharedCreatureObjectTemplate::install` was really `registerMe`. In each
`Shared*ObjectTemplate` class, `install()` is a header inline that sets
`ms_allowDefaultTemplateParams` and calls `registerMe()`. The compiler
inlined it into its caller, so the remaining out-of-line function, whose
whole body is `registerTemplate(tag, create)`, is `registerMe`. A scan of
every `*Template::install` name found 18 more with that body. All are now
`X::registerMe` at their `.cpp` lines, and the old names are rejected.

**Bad function starts.** Ghidra has two bogus function entries in the middle
of real functions: 0x008F2F6E inside `finishWritingEmailsToDisk`, and
0x0050889B inside `TestIoWin::TestIoWin`. It also has some one-instruction
`jmp` functions that the review packets leave out (Ghidra marks them as
thunks), for example `NetworkScene::quit` and `SimplePolyPrimitive::draw`.

## Thirty-third round: 30 files, 280 functions

| | Count |
|---|---|
| Functions reviewed | 280 |
| Matched (65 strong, 3 weak) | 68 |
| No source counterpart | 212 |
| Accepted | 68 |

Audit: 207 existing names checked, 0 wrong; 8 missing lines filled. This was
the first round on the refreshed decompile, so callee names in the C were
current. Matches came mostly from distinguishing constants (enum ranges,
60/3600/86400, IFF tags), field offsets and `ExitChain::add` arguments.

### Audit of widely called small functions

A wrong name on a small function that is called from many places misleads
every caller's decompiled C and every pass that uses callee names. All 172
heuristic engine names on functions of at most 120 bytes with 25 or more
callers were checked against their bodies and a sample of callers.

**Result:** 161 correct, 9 wrong function, 2 no source counterpart (6.4%
wrong).

| Kind of error | Examples |
|---|---|
| Inlined STLport helpers | `CommandParser::getErrorMessage` is `_STL::__copy`; `CuiCombatManager::fillSpamOrder` is `basic_string::~basic_string`; `basic_string::rfind` is a `reverse_iterator` constructor |
| Inline wrapper named in place of its callee | `MessageBase::isType` is `makeMessageTypeFromString`; `Object::move_o` is `move_p`; `CuiChatRoomManager::destroyRoom` is `findRoomNode` |
| Inlined header method of another class | `Object::rotateTranslate_o2w` is `Transform::rotateTranslate_l2p`; `WorldSnapshotReaderWriter::Node::isInWorld` is `Object::isInWorld` |
| Statically linked C runtime | `Iff::getCurrentName` is CRT `isprint`; `FormattedString::sprintf` is CRT `sprintf` |

All of them are corrected, and the old names are rejected. The CRT
functions led to a body review of the whole CRT block; see below.
