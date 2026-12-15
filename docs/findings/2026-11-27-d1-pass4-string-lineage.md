# 2026-11-27: D1 pass 4, string literals against lineage bodies

Registry: **13,355 named functions** (was 11,849), 14.5% of 91,795 non-trivial
functions.

## Method

- `tools/ghidra/ExportFunctionStrings.java` exports every (function, string)
  reference pair: 17,157 strings of four or more characters, 45,435 pairs.
- `tools/python/source_calls.py` now also reads headers (`.h`, `.inl`,
  `.hpp`), inline functions inside class bodies and template definitions, and
  records each definition's string literals: 88,784 definitions (was 58,448),
  22,719 strings used by exactly one definition.
- `tools/python/string_names.py` treats a string as discriminating when one
  lineage definition uses it and one target function references it. A
  function is named when two such strings (or one of 12+ characters) point at
  the same definition and none disagrees.

862 functions were named this way (`string-lineage;strings=N`; strong with
three or more strings).

## Validation

1,652 candidates; 790 of them already had a registry name from another
method. 761 agree exactly (96.3%). The 29 disagreements are spelling
differences rather than wrong functions: the registry row is
`XNamespace::install` where the lineage definition is `X::install`, or the
registry keeps a namespace prefix (`DirectInputNamespace::Device::update`)
that the lexical extractor drops. None points at a different function body.

## Knock-on effect

The wider definition set and the new anchors let the call-graph pass
(`callgraph_names.py`, both directions) add another 644 rows. Its hold-out
precision on the final registry is 99.2% (613 of 618).

## One decompiler failure

The full decompile covers 246,881 of 246,882 functions. `0x00628FD0` (826
bytes, called from `PlayerCreatureController::realAlter`) fails in every
simplification style with "Free varnode has multiple descendants".
`tools/ghidra/DiagnoseDecompile.java` and `RetypeAndDecompile.java` hold the
diagnosis tooling. Ruled out so far: decompiler options, and the return type
of the one float-returning callee. Open: the function's own prototype (it
reuses parameter slots as float temporaries), callee signatures, bisection,
a newer Ghidra build.

### Resolved: `0x00628FD0` is `computeAutoFollowInputEquivalent`

The function is `PlayerCreatureControllerNamespace::computeAutoFollowInputEquivalent`
(lineage `PlayerCreatureController.cpp`). Evidence: five parameters of the
same kinds, the only caller is `PlayerCreatureController::realAlter`, the same
control flow (enemy test, `States::RidingMount` = 0x1b, mount substitution),
and the constants 0.5, 3.0, 0.3, 0.8, 0.5 plus the 0.34375 / 0.25 weights of
`Vector::approximateMagnitude`.

Explicit prototypes (four variants) did not help the decompiler either. The
cause is x87 values kept live across the branches at `0x00629200`–`0x0062923B`.
A manual reconstruction from the disassembly is in the vault
(`decompiled/0062/00628FD0.c`, marked `manual` in `index.tsv`); it has been
read against the lineage body but not machine-verified.

Reading it also identified eleven callees by position (`Object::getNetworkId`,
`NetworkId::operator==`, `CreatureObject::getState`, `Transform::Transform`,
`Transform::yaw_l`, `Vector::Vector`, `Transform::rotate_l2p`,
`Transform::getPosition_p`, `Vector::operator-`,
`Transform::rotateTranslate_p2l`, `Vector::normalize`), added as `tentative`
with evidence `manual-disassembly`. Not yet tried: a newer Ghidra build.

### Update: Ghidra 12.2 decompiles `0x00628FD0`

The packed 12.0 database imports into Ghidra 12.2 (which needs Java 25), and
12.2 decompiles the function without error. Its output confirms the
identification: same callees, same constants, same control flow as the
lineage body. It also corrects one detail of the hand reconstruction, the
weights of the inlined `Vector::approximateMagnitude` (largest + 0.34375 ×
middle + 0.25 × smallest). The vault now holds the 12.2 output for this
function; every function has machine decompiler output.
