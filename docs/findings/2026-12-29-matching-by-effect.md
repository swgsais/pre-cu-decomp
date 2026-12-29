# Matching small functions by what they do (2026-12-29)

About 17,600 list entries were left, most of them template instances and
helpers of a few instructions. Byte patterns do not match across the two
compilers and many bodies look alike, so three facts were combined:

- **Effect.** `tools/python/effect.py` runs a function on symbols instead of
  values and writes down its memory writes, calls, branches and result in a
  normal form. Of 25,685 known pairs that it could work out on both sides,
  17,125 came out equal. It gives up on loops, so those are not matched here.
- **Callers.** A candidate must be reachable from our version of every matched
  caller. The call graph comes from a build without inlining.
- **Clean-up blocks.** 4,527 functions of the target are only called from
  exception clean-up blocks, so they are destructors. Our own graph needed the
  same calls, and a build with optimisation off, because the optimiser drops
  calls to functions that it knows are empty.

An empty clean-up function in a container is one of two things: the allocator
member (`_STLP_alloc_proxy`) in the container itself, or the temporary
allocator in the constructor of a map or set, which comes first in the list.

**Reliability.** With a tenth of the known pairs hidden, 873 were found again
correctly and 7 wrongly (the wrong ones do the same thing as the right one).
This sample has almost no functions that are only called from clean-up blocks,
so it says little about those. Of the 3,551 new matches, the side-by-side run
found 5 wrong: deallocators for elements of another size. They were taken out.
75 of the functions not switched on before could not be compared that way.
Matches that rest on the order of calls in a single caller are marked
`tentative` in the list.

**A fault in the hook tool.** Rebuilt functions that are not switched on get a
five-byte jump to the original. The objects built for size have no padding, so
in functions shorter than five bytes the jump overwrote the start of the next
one. The run with the previous list crashed at start because of it. Such
functions now stay as rebuilt (`hook_rev_list.py`).

Result: 53,202 functions switched on, 153,574 of 167,669 list entries rebuilt.
Static checks found no new wrong pair. After the fix, one world run and three
runs of the character screen had no crash and no graphics error. The figure
check gave 10.2, 8.2 and 1.1 with a limit of 6; the pictures of the first two
show the same intact figure with the head turned, part of the idle animation.

## Second pass (round 59)

2,459 more list entries are matched, 1,250 of them marked `tentative`. New in the
matcher: the search looks through the whole call graph of a caller when the
short search finds nothing; the element size in the provisional name must fit;
a function that is the only one of its kind in one container type is accepted
when the other candidates occur in many. Proposals that rest on the name alone
were kept only when the side-by-side run could compare them and saw no
difference: 331 stayed, 186 proposals were dropped.

**Mistakes found and corrected.**

- *The return value was not compared.* Functions that write nothing had the same
  effect whatever they returned. Ten matches were wrong because of it, and an
  eleventh (`01210430`) rested on its name alone. Six of them were in the list published with
  round 58: `00408EC0`, `00567AB0`, `007237A0`, `011EE8E0`, `011EE900`,
  `011EE920`. They are open again. None was switched on. `xor eax, eax; ret` is
  never an empty destructor.
- *The element size was not compared.* Five functions switched on in round 55 or 58
  worked on elements of the wrong size: `0071D910`, `0071EE20`, `0080B010`,
  `0080B060`, `012A8CE0`. `0071D910` belongs to a list of numbers, and ours
  treated the numbers as texts and released them. It is reached when the client
  data of a manufacture schematic is destroyed. No test run came there.
- *`~vector` or `~_Vector_base`.* When the caller destroys the elements in a
  loop of its own just before the call, the function called is
  `~_Vector_base`. This corrected `0062D760`, `0067D230`, `0072F060` and
  `0081FE40`. `00B9CDC0` and `01292C70` looked the same, but their callers have
  no loop: the names were right.

`tools/python/hook_stride_check.py` now reads the element size from both versions
of every matched vector and allocator function. 1,366 agree. One is reported,
`006BCB60`, and was read: both use 12. For 3,910 functions no size can be
read this way, so they are not covered.

Result: 55,657 functions switched on, 156,027 of 167,669 list entries rebuilt.
The world run and the three runs of the character screen had no crash, no
graphics error, and figure values of 1.5, 1.5 and 1.7.
