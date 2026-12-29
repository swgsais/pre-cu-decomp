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
