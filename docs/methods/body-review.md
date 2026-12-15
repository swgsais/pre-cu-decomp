# Body review instructions

You are helping a reverse-engineering project name functions in a 2005 Windows game client binary by matching Ghidra decompiler output against later-era C++ source of the same engine ("lineage" source). This is read-only analysis: do not modify any file except your two output files, and do not run git.

## Packets
Each packet (JSON) describes ONE lineage source file:
- `source`: absolute path of the lineage .cpp (read it; read its header too if you need the class layout — usually next to it or under a sibling include/public directory).
- `sequence`: the binary's functions in ADDRESS ORDER covering this file's address range plus about six functions of margin on each side (the margin may belong to a neighbouring source file). Entries with a non-empty `name` are already named: `line` = line of that definition in this source when the name came from this file; `other_file` is set when the name belongs to a different source file. Entries with an empty `name` are the functions you must identify; `c` is the path of the Ghidra decompiled C, `size` the size in bytes. Some carry `provisional_role`: an automatic guess of what the code does (e.g. `pc_misc_set_global_byte_...`, `pc_foundation_mbm_operator_new_...`); such a function may still be a real source function (a setter, a per-class operator new) or a compiler/STL helper — decide from the body. The decompiled C of any already-named function at address 0xAABBCCDD is at <decomp-vault>/decompiled/AABB/AABBCCDD.c.
- `unmatched_definitions`: definitions in the source (name + line) not yet assigned to a binary function. File-static functions and definitions under `#if` may be missing from this list — match against the source file itself and always report the line of the exact definition (the exact overload; the out-of-class definition, not an in-class declaration).

## Facts you can rely on
- The linker keeps one source file's functions in source order: address order equals definition order in most cases. Exception: member functions defined INSIDE a class body in the .cpp are emitted where first used, not at their source line.
- The binary is from 2005 and the source is later-era: some source functions did not exist in 2005, some 2005 functions have no source counterpart, and inline/template functions (STL helpers, destructors of temporaries, compiler-generated code) are emitted into the same range with no .cpp definition. Many unknowns legitimately have no match.
- In decompiled code, `pc_stl_...`, `pc_crt_...`, `pc_misc_...` are provisional role names of classified helpers; `FUN_xxxxxxxx` are unknown; `Class::method` names are engine functions identified earlier, mostly by automatic heuristics that are right about 95% of the time. The decompiled files are being regenerated in the background, so a header may show an older name than the packet; trust the packet.

## Task 1: identify the unnamed functions
For every entry with an empty `name`: read its decompiled C and decide which source definition it is by comparing the body (callees by name, string literals, constants, control flow, parameter count, field offsets consistent with neighbouring methods) together with its position. Only claim a match when body evidence supports it; position alone is not enough. Be conservative: a wrong name is worse than no name.

Write `<batch>.tsv` (path given in your task), tab-separated with this header and one row per unnamed entry:
va	file	name	line	verdict	evidence
- `va` as in the packet; `file` = the packet's `file` value
- `name` = the full qualified name exactly as the source defines it (same spelling style as `unmatched_definitions`), empty if no match; `line` = line of that exact definition
- `verdict`: `match-strong` (several independent body features agree), `match-weak` (plausible: one feature plus position), `no-source-counterpart` (compiler/STL/inline helper, 2005-only function, or it belongs to a neighbouring file), or `unknown`
- `evidence`: one short sentence naming the concrete features. No tabs inside fields.

## Task 2: audit names that are already there
For each already-named entry that has a `line`, open its decompiled C briefly and check that the body fits that exact definition. Flag only the ones that are clearly wrong, point at the wrong overload, or carry a declaration line instead of the definition line.
Write `<batch>.audit.tsv` with header:
va	file	current_name	current_line	problem	correct_name	correct_line	evidence
- `problem`: `wrong-function`, `wrong-overload` (also use this for a declaration line), or `no-source-counterpart`
- `correct_name`/`correct_line`: fill when you can identify the right definition, else leave empty.
You may also list already-named entries that have NO `line` when their body
clearly identifies the definition: use `problem` = `wrong-function` if the name
is wrong, or `missing-line` if the name is right and only the line is missing
(fill `correct_name` with the same name and `correct_line` with the exact
overload's line; leave `current_line` empty). Do not count these in `#checked`.
Add one final line starting with `#checked` followed by a tab and the number of already-named functions you actually checked.

## Reply
Reply briefly with: counts per verdict for task 1, number checked and number flagged for task 2, and any systematic problem you saw.
