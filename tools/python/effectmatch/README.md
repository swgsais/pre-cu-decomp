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
`difftest.py` afterwards: it found five deallocators matched to an element of another size.

After a link also run `../hook_stride_check.py`, which compares element sizes. Write proposals that turned out
wrong to `data/recomp/effect_reject.txt` (address and symbol), so that the matcher does not make them again.

`container_anchors.py` uses the matched start-up routines of global variables as extra callers. The scripts that
make its three input files (`build/orginit.pkl`, `ourinit.pkl`, `initmatch2.pkl`) are not in the repository yet.
Without these files the matcher runs with fewer callers and finds less.
