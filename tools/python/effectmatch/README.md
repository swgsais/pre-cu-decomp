# Matching small functions by what they do

For template instances and helpers of a few instructions, which each compiler arranges its own way.
Run from the repository root with `SWG_EXE` set to the path of the target; every step writes to `build/`.

1. `build_objects.py build/ob0` and `build_objects.py build/obd od`: all units without inlining, and
   without any optimisation. The first gives the bodies, the second a call graph that also has the
   calls to empty functions, which the optimiser drops.
2. `object_calls.py ob0`, `object_calls.py obd`, `object_code.py`, `object_cleanup_calls.py ob0`,
   `object_cleanup_calls.py obd`: call graphs, bodies, and the calls made by exception clean-up blocks.
3. `original_cleanup_calls.py`: the same clean-up calls in the target, from its unwind tables.
4. `all_effects.py`: the effect of each function (`../effect.py`): memory writes, calls and results in
   a normal form, by symbolic execution.
5. `match.py`: accepts a function of ours when it has the same effect and all matched callers reach it,
   and no other does both. `match.py 1` hides a tenth of the known pairs first and counts mistakes.

A match is a proposal. The size given to the allocator is not part of the effect, so run
`difftest.py` and `../dealloc_size_check.py` afterwards. Both find functions that free blocks of another size.

After a link also run `../hook_stride_check.py`, which compares element sizes. Write proposals that turned out
wrong to `data/recomp/effect_reject.txt` (address and symbol), so that the matcher does not make them again.

`container_anchors.py` uses the matched start-up routines of global variables as extra callers. The scripts that
make its three input files (`build/orginit.pkl`, `ourinit.pkl`, `initmatch2.pkl`) are not in the repository yet.
Without these files the matcher runs with fewer callers and finds less.

## Functions with loops

The effect of a function with a loop cannot be written down. For library functions the partner is found by running:

1. `loop_candidates.py` lists for each open function the instances with the same member name that all its matched
   callers reach. `loop_candidates.py 5` does it for 500 hidden known pairs.
2. `trial_run.py prep`, `../coff_subset.py`, then a second link with the response file from `trial_link.py`: a DLL of its own that holds
   every candidate. Without `/INCLUDE` the linker drops them.
3. `trial_run.py run` compares every open function with each of its candidates.
4. `trial_select.py` keeps a function only when one candidate agrees and no other is left open. Equal twins are
   told apart by the number of arguments at the call sites, or stay open.

## Order of calls

Twins that behave the same are told apart by where they are called. `call_env.py` saves the call lists of both
sides, then `call_order.py` lines up, in each matched caller, the calls that have the same member name. Where both
sides have the same number of them, the position gives the partner. `call_order.py effect` does the same with the
computed effect in place of the name.

Where it contradicts a known match, the known one is usually right. Use it for open functions only, read the
contradictions, and run every proposal through `difftest.py` and the two size checks. A start of the game with the
*old* allow list and the *new* library is still needed: it is the only run in which our code jumps back into the
newly matched originals.

## Position in the target

Each source file occupies one stretch of the code. `match_position.py` accepts a function when it is the only one with
its effect in that stretch and ours is the only one in the object of that file. `match_loop.py` repeats this
and `match.py` until neither finds more, because every new pair is a caller for the next pass. The inputs
`build/loose.pkl`, `newsyms.pkl` and the file table come from scripts that are not in the repository yet.

`trial_candidates.py` makes a wider candidate list for the side-by-side run: functions of the right source file that all
matched callers reach, also without a known member name. `trial_ties.py` then decides between candidates that agree equally well:
by the matched callers, by the full name, by the order of calls, or because the others are taken.

`effect_code.py` follows a call to a matched function only when that works on both sides. Otherwise one side shows the call
and the other its contents, and equal functions look different.

## Place in the calling function

1. `call_sequences.py` writes every call of every function in code order, with repeats, on both sides. The calls made by
   exception clean-up blocks are kept apart, in the order of their states.
2. `align_calls.py` lines up the calls of each matched caller with ours. Ours is a tree: a call that the target does not
   make is opened, because the old compiler may have put it inline. Known pairs are the fixed points. An open call may
   stand only against a function with the same argument bytes and the same effect. This also identifies empty functions.
   `align_calls.py 7` hides a tenth of the known pairs and counts mistakes. `ALIGN_HIDE=file` judges the listed symbols
   again; a symbol whose callers use another address was matched to a copy with the same code.
3. `choose_instance.py` ranks the template instances that do the same, for what is left. With a clear lead (gap 3 or
   more) it was right for 95% of the hidden pairs, with a lead below 1 for 42%. The second kind gets the note
   `instance-uncertain:one-of-N` in the function list.
4. `WIDE=1 trial_candidates.py` gives functions without a known role up to 16 candidates that few other callers reach.

A deleting destructor that makes a single call besides `operator delete` calls the destructor of its class.

`stack_args.py` holds two quick vetoes that the other scripts ask for: the argument bytes the callers push, and the exact
code of originals shorter than 5 bytes. Run it after `object_code.py` and whenever the library was rebuilt.

`../export_anonymous.py FILE…` makes the functions with types of unnamed namespaces public in objects and libraries. Run it after each
compile and before `object_calls.py`, or these functions stay invisible.

`TRIAL_MAX=32` (for `trial_candidates.py` and `trial_run.py`) compares up to 32 candidates per function. `trial_assign.py` runs last. It gives
each function that is left one of its equal candidates and notes `instance-uncertain:one-of-N`.

`judge_pairs.py NAME` reads a finished run of `../difftest.py` and lists wrong results. Run it over the whole hook table after each round,
not only over the new functions. `trial_select.py` and `trial_ties.py` use the same rule.

## Round 74

- `unwind_owner.py EXE VA...`: owner function and unwind state of a clean-up piece, with the calls around that state.
- `unpaired_callees.py DLL MAP PAIRS OPEN`: what our version of each rebuilt caller calls that has no original partner. Names open functions.
- `self_loading.py EXE`: paired functions that load their own `this`. A member function in this list is a wrong pair.

## Round 75

- `copy_vs_assign.py EXE`: copy functions whose original assigns while the name says it constructs, or the reverse.
- `signed_compares.py EXE DLL MAP PAIRS`: functions that compare signed on one side and unsigned on the other.

## Round 76

- `load_signs.py EXE DLL MAP PAIRS`: functions that widen or divide signed on one side and unsigned on the other.
- `ctype_args.py EXE DLL MAP PAIRS`: how characters are widened before `tolower`, `isspace` and the like.

## Round 77

- `call_constants.py EXE DLL MAP PAIRS`: constants that only one side passes to a call. Small numbers count too.
- `null_guards.py EXE DLL MAP PAIRS`: calls whose object pointer only one side tests for null.
