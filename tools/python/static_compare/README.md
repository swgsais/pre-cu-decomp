# Comparing both sides without running them

Each script walks the reachable code of a rebuilt function and of its original and compares one property. Differences that come from the
compiler stay in the lists, so the rows have to be read. None of them proves that two functions are equal.

Arguments, unless a script says otherwise: `EXE DLL MAP PAIRS DEPTH`. `PAIRS` is `build/hooks/pairs.txt`, and `DEPTH` is how many levels of called
functions may hold the missing item, because one side often inlines a small function. Results go to `build/<name>.txt`. `build/_livel.txt` is the
list of live addresses, one per line.

| Script | What it compares |
| --- | --- |
| `texts.py`, `texts_absent.py` | every text in full length, narrow and wide. `texts_absent.py` lists the texts that do not exist in the other program at all: start there |
| `float_globals.py`, `float_constants.py` | floating point constants, exactly. The first script works out what the start-up functions store in constant globals. Run it first |
| `int_constants.py [rev]` | integers, with room for folding and for neighbours by one |
| `off_by_one.py`, `compare_limits.py` | the cases that `int_constants.py` lets through: `V` against `V + 1`, and `x > 4` against `x >= 4` |
| `switch_cases.py` | which values lead to the same case. It follows compare chains and jump tables. A case that only returns counts as its own group when one compiler gives it its own exit |
| `field_bits.py` | single-bit tests and writes, as pairs of offset and bit |
| `compared_fields.py`, `compared_fields_filter.py` | object fields that only one side compares |
| `memory_work.py` | which kinds of memory work a function reaches |
| `built_texts.py`, `built_texts_reverse.py`, `built_texts_show.py` | how many text objects a function builds. Our side is counted in a build without inlining (`build/ob0/`). `DEPTH` must be given and is not used |
| `exception_frames.py` | exception frames on one side only. Mostly compiler differences |
| `virtual_base_tables.py [all]` | contents of the virtual base tables |
| `offset_filter.py EXE DLL MAP PAIRS TSV DEPTH` | takes explained rows out of `../effectmatch/object_offsets.py` |
| `table_store_filter.py FILE` | takes base classes out of `../effectmatch/table_stores.py ... all` |
| `function_extent.py`, `unreached_code.py` | true end of every registered function, and code that no function reaches. They read only the original (`SWG_EXE`) |
| `null_checks.py EXE DLL MAP PAIRS`, then `null_checks_show.py`, `null_checks_rows.py` | null checks that only one side makes, named by where the checked value comes from. The lineage has checks that the game lacks |
| `call_constants.py EXE DLL MAP PAIRS [VA...]` | the constant arguments of every direct call, along all paths |
| `return_use.py EXE PAIRS` | how the original's callers read a result (`al`, `ax`, `eax`) against the declared return type |
| `integer_in_float.py EXE PAIRS` | integers that go into a floating point sum without a cast to float |
| `fpu_control.py` | every place that sets the precision of the floating point unit |
| `constant_expressions.py DLLBASE PAIRS`, `float_global_divisions.py`, `special_float.py EXE DLL MAP PAIRS` | constants computed at run time, divisions by constants from start-up code, and square roots, sines and remainders per function |
| `float_bodies.py DLLBASE PAIRS VA...` | both bodies as short instruction lists, with float constants |
| `x87_expressions.py DLLBASE PAIRS VA[:path]...` | symbolic execution of x87 code: every value a function stores, as an expression in its arguments and fields. `path` is one letter, `T` or `N`, per conditional jump |
| `float_functions.py`, `sum_order.py DLLBASE PAIRS LIST`, `sum_order_statistics.py` | sums and products that are equal as algebra but grouped differently. It runs both sides along up to 40 paths (`-p`) |
| `instruction_counts.py EXE DLL MAP PAIRS KIND` | how often a function compares (`fcom`), divides (`fdiv`, `idiv`), takes a root (`fsqrt`) and so on. `float_compares_show.py`, `divisions_show.py` and `divisions_both.py VA...` print the places. A function that divides several times by one variable has one division in the original |
| `signed_float_constants.py EXE DLL MAP PAIRS > build/signed_float_constants.txt`, `signed_float_constants_rows.py` | floating point constants with their sign. `constant_uses.py DLLBASE PAIRS VA=CONST...` prints the places |
| `cross_file_calls.py`, `plain_calls.py [PAIRS]` | calls to a normal function of another source file that only one side makes. A compiler without link-time code generation cannot inline those. They need the build without inlining (`build/ob0/`) |
| `global_names.py`, `global_votes.py`, `named_globals.py DLLBASE PAIRS` | names of the original's globals, taken from their start-up and clean-up functions, and which function uses which named global |
| `startup_names.py`, `startup_names_by_file.py` | globals with start-up code per source file: header constants that were added later show up here |
| `start_values.py cmp`, `start_values_rows.py` | the values of all bound variables after the start-up code of both programs has run. `DT_GLOBALS=NAME` makes `difftest.exe` write the memory (`NAME.org`, `NAME.cpy`, `NAME.mem`) |
| `start_texts.py`, `start_values_unbound.py` | the same for the texts that variables hold, and for variables that are not bound, by name |
| `variable_use.py EXE DLL MAP PAIRS`, then `variable_use_rows.py`, `variable_use_addresses.py`, `variable_use_inside.py`, `variable_use_show.py VA...` | how each bound variable is used on both sides: kind of access, stored constants, order, exact addresses |
| `global_users.py HEXVA...` | every instruction of the original that names an address |
| `verdict_changes.py OLD NEW`, `verdict_counts.py NAME...` | differences between two result files of `../difftest.py` in `build/dt/` |
| `find_text.py TEXT...` | raw byte search of the original for a text |
| `arguments_read.py EXE DLLBASE PAIRS > build/arguments_read.txt`, `arguments_read_rows.py KIND` | stack arguments that only one side reads, and functions that return `this` on one side only. KIND is `orig`, `ours`, `both`, `reto` or `retc`. It found two wrong names that the types, the sizes and the test results had let through |
| `arguments_read_rows.py KIND > build/f525c_KIND.txt`, then `arguments_read_typed.py orig|ours|both` and `results_typed.py` | the same rows, only for parameters with a known place and type, and for functions with a result type. Every row of these short lists can be settled by reading |
| `value_origins.py EXE DLLBASE PAIRS [VA...] > build/value_origins.txt` | where every call argument, the object of every call, every stored member or global and every result comes from. Read the rows marked `=` first: both sides have the same number of places. `F_BIND` names the table that gives our variables their original address (default `build/hooks/bind.txt`) |
| `run_all.py TAG DLLBASE PAIRS [NAME...]`, `run_all_changes.py TAG1 TAG2 [NAME...]` | runs all comparisons for one build (about ten minutes), and lists the functions whose rows are new or gone between two builds |
| `constructor_calls.py DLLBASE PAIRS` | calls that one side makes inside the "new" branch and the other after it: they belong to the constructor of the new object |
| `library_calls.py DLLBASE PAIRS` | every C library function that live copies call, with the callers. Functions that keep a state or round belong to the original's library (`recomp/hooks/original_runtime.cpp`) |
| `changed_rows.py NEW OLD` | rows of a result whose function was not in an older result |
| `constants.py`, `direct_callers.py` | older constants check, and all direct callers of an address |

What they found so far is in `docs/findings/2027-01-02-round-80.md`.

Lessons:

- Do not leave out a whole kind of row unread. The pitch limit of the free camera was listed once and lost because rows with only floats were dropped.
- A walk must stop after a call that never returns (`_CxxThrowException`), or it runs on into the next function.
- State numbers of exception frames (`[ebp-4]`) and alignment filler look like constants and code.
- `texts.py` misses a text that the old compiler copies with `mov cl, [reg + text]`, because the address is a displacement there. Confirm every missing text with `find_text.py`.
- `DLLBASE` is the path of a rebuilt x87 DLL without `.dll`, with its `.map` beside it. The float scripts that read x87 code say nothing about an SSE build.
- A different grouping is only a difference in our source when the function spells out the sum itself. The old compiler orders the sums of an inlined
  helper differently from place to place.
- `sum_order.py` rows with an expression on one side only are mostly values that the other side keeps on the stack.
- A variable of ours that is bound to the wrong address of the original passes every comparison of sets, and it passes the side-by-side test when its
  functions stay undecided. Start values and start texts show it.
- `a + (int)(f * c)` is written as `a - (int)(f * -c)` by both compilers. Compare the constants with their sign before you say that the original subtracts.
- Loop ends look like the address of the next variable. `variable_use_inside.py` at least drops addresses that lie behind the end of the function.
