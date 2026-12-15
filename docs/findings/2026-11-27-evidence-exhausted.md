# 2026-11-27: the automatic original-name passes are exhausted

## Test

`tools/python/region_names.py` is the most permissive matcher built so far.
It restricts candidates to the lineage library whose code surrounds a
function (link order keeps a library together) and then needs only three
points of evidence (a shared named callee scores 1, a shared string 2), with
a unique best match in both directions.

- Re-predicting already named functions: 99.6% exact (2,538 of 2,548) at a
  minimum score of 3, 99.5% (4,993 of 5,019) at 2.
- New names on the current registry: 26 at a minimum score of 3, 7 at 2.

High precision with almost no yield means the functions still unnamed carry
no usable signal for this family of methods: no named callee that a lineage
body of their library also calls, and no string.

## What the remaining 22,665 unnamed functions are

- 11,584 are in groups of code-identical functions not yet reviewed
  (template and inline instantiations).
- 11,081 are unique bodies. 15,081 of all unnamed functions lie between
  functions of the same library but of different files, that is in
  translation units with no named function at all.
- Segmenting `.text` at runs of static initializers gives 1,103 segments for
  about 2,700 client source files, so translation units without static
  objects cannot be separated this way: 459 segments map to one file, 240 to
  several, 404 to none.

## Consequence

Further original names need a different kind of evidence:

1. per-function comparison of decompiled code with candidate lineage bodies
   of the same library (constants, control flow, field offsets), which is
   reading work per function rather than a table join;
2. the static-initializer fingerprint of each translation unit against the
   header-include closure of each lineage file, to place the files that have
   no named function;
3. review of the remaining code-identical groups for provisional roles.
