# A build without inlining, and running both sides without the game (2026-12-28)

Target: `SwgClient_r.exe` 0.0.119.798
(SHA-256 `58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`).

## Matching template instances through an uninlined build

The original keeps thousands of small STLport functions as separate code that
our compiler expands in place, so our DLL had nothing to match them with.
Compiling every unit a second time with `/O1 /Ob0 /Oy- /Gy` keeps each instance
as a function of its own and gives the complete call graph: 123,266 functions,
83,893 of them STLport.

An original is matched when all its known callers can reach exactly one
function of the same family in that graph, with the same number of argument
bytes, a fitting element size and, where the registry already had one, the same
type. With 10% of the known pairs hidden the method finds 157 of them and
returns another symbol for two, both of which are the same type under a second
name. 9,800 functions were matched this way, 20 of them had been blocked before
because a wrong overload had been chosen.

`tools/python/coff_subset.py` copies the wanted functions, with everything they
need, out of these objects into the library that the DLL is linked with. Two
things matter there:

- A weak external has to stay weak with its fallback
  (`__global_delete`, 210 unresolved symbols otherwise).
- The copied symbols must never be matched by name, only by their pair row:
  they bring in overloads that made earlier unique names ambiguous.

The pairs are in `data/recomp/uninlined_pairs.tsv`.

## Side-by-side test

`recomp/difftest/difftest.cpp` maps the original image at its own base and the
DLL next to it, without running either program. It then calls an original and
its copy with the same made-up memory (18 different fillings: pointers into the
block, small numbers, zeros, floats, a small valid tree) and compares

- the number of argument bytes removed,
- the memory written,
- `eax`, or `st0` when a number is left on the FPU stack.

A function that needs the system faults on both sides and stays undecided.
Both start-up tables are run first (26,089 of 26,339 initialisers of the
original and 28,785 of 29,156 of ours get through), so constants such as string
ids exist, and both sides allocate from the same place in the same order.

    python tools/python/difftest.py run <original.exe> <list of addresses> <name>
    python tools/python/difftest.py show <name>

It takes three minutes for 10,000 functions and found these wrong matches,
all of which had passed the static checks:

| Address | Was taken for | Is |
|---|---|---|
| 0x01250FB0 | copy constructor of a string | copy constructor of `SuiWidgetProperty` (two strings) |
| 0x00771250 | `vector::size` | reads through one more pointer, open |
| 0x0083BE80 | `__pop_heap` | takes no value argument, open |
| 0x0083BC00 | `__unguarded_linear_insert` | `__linear_insert` |
| 0x00A9DCA0 | copy of a pair | copies one member only, open |
| 0x0118F1D0 | pair of a string and a pointer | stores two plain values, open |
| 0x005FF3B0 | constructor of `vector<int>` | `_M_initialize_aux` |
| 0x006824B0 | copy constructor of a pair | its assignment |
| 0x0077DB40 | `vector(size)` | `_Vector_base(size, allocator)` |
| 0x0096F110 | `less::operator()` | `operator<` of the pair, a plain function |
| 0x004B6540, 0x00A2F1B0 | tree iterator from a node | copy of the iterator |
| 0x00B99F20 | `shared_ptr` from a pointer | copy of the `shared_ptr` |
| 0x01113CC0 | `append(first, last)` | the variant with an iterator tag |

The first one stopped the client in the run with the *old* list of live
functions and passed in the run with all new ones: a matched function that is
not live jumps back to the original, and there every live caller of the string
copy constructor went to the wrong address.

146 tree functions named `clear` were destructors: they empty the tree and then
free the header node. The caller sees no difference (one object, no argument),
and the test could not decide them because the made-up memory was no valid tree.
What gave them away is the exception frame: 330 other `clear` have none.
`tools/python/hook_frame_check.py` prints every family of library functions in
which the same shape of our copy is matched with originals with and without a
frame. The test now also has six fillings with a small valid tree.

Differences that mean nothing:

- One byte, or three equal bytes, in a tree or hash table constructor: the
  original copies an empty comparator from its stack.
- Links in freed memory, when our copy has the node pool expanded in place.
- `eax` after a void function, and the upper bytes after a `bool`.
- The last bits of a float: x87 and SSE round differently.

The same comparison over the 40,087 functions that were already live shows
about 1,400 with a difference. Many are of the harmless kinds, the rest is the
list for the next round.

### Later additions to the test

- **Sizes.** The test records how many bytes each side takes and gives back.
  A plain allocator function looks the same for every element type, so only the
  size tells a wrong instance apart. This found seven wrong matches.
- **Stack overflow.** A function that recursed without end used to end the
  whole test process and lose the functions after it. The test now keeps a
  stack reserve and carries on in a new thread.
- **Compiler settings.** The uninlined build must use exactly the settings of
  the main build. It first lacked the 32-bit `time_t` setting, so every copy
  holding a date had the wrong size.

### Result of round 55

- 9,785 new functions were in the table. 7,309 agree fully, 1,387 differ only
  in eax (mostly functions that return nothing), and 656 stayed open because no
  made-up input ran far enough. The rest fault on one side only, or show a
  small memory difference that was looked through; four hashtable constructors
  (0x00EF0600, 0x010FB780, 0x012AB5C0, 0x012AB7C0) were not examined closely.
- 9,576 of them are switched on. The game runs passed, including one with only
  the functions of round 54 and the new library, which had crashed before the
  146 destructors were corrected.
- 0x004AD770 is still matched wrongly in this round: the original clears three
  values (12 bytes), the paired `CollisionInfo` constructor writes 32 bytes.
  It is the first item for the next correction round.

### Round 57: corrections from the test over all switched-on functions

The test ran over all 49,663 switched-on functions. Three mistakes of the test
itself came out first: x87 results have to be compared as numbers, not as bits;
a NaN is equal to any other NaN; and the free list of our node allocator has to
be emptied before every function, or a block from the function before is handed
out where the original asks for a new one.

Wrong matches, corrected:

- 0x004AD770 is `Vector::Vector()`, 0x0086B480 the constructor of
  `ClearFrameBufferRenderCommand`, 0x014087D0 the constructor of
  `DynamicVariableList`, 0x01196E70 the `Archive::get` for a `Vector`, and two
  `MyCallback` destructors were swapped between source files.
- 19 exit routines (0x004B1960 to 0x0128C410) were matched with the destructor
  of `VectorPointerPool`. They are registered with `atexit`, take no arguments
  and destroy one static free list; the compiler inlined the destructor there.
  `tools/python/hook_atexit_check.py` looks for this kind.
- `tools/python/hook_double_check.py` lists symbols that are matched with more
  than one original, which is nearly always wrong for one of the two.

Differences in the sources, corrected:

- `member()` in an initialiser list. For a class without a constructor of its
  own, today's compiler clears the member and the target's compiler left it
  alone. Twelve constructors cleared more than the original.
- `UIBaseObject` does not set its debug marker, and the `IoWin` destructor does
  not clear its name pointer.
- `setValue` of the customisation variables returns nothing. The ranged and the
  palette kind pass the value on to the dependent variable even when it is out
  of range; ours stopped there.
- `computeAccuracy` (0x010A9560) returns something its callers read as true when
  there is no player controller; ours returned false.
- `Unicode::wideToNarrow` assigns the range over the old text. Ours cleared the
  text, reserved, and added one character at a time.

Result of the round: 49,653 functions switched on. Ten left the list. Nine are
the exit routines of `getNodeFreeList`, whose symbol is private to its object
file in our build and cannot be linked to the table; one is `operator+` for two
wide strings (0x004DCCD0), which only has a call-site match at the moment.

One world run and five runs of the character screen had no crash and no
graphics error. In two of the five the figure check gave 6.5 and 9.9, above the
limit of 6. The pictures show the same figure with its head turned another way,
part of the idle animation; earlier builds gave 8.3 and 9.1 now and then.
Of the differences that are left in the comparison, those read so far came from
impossible inputs, padding or number overflow. Not every one has been read.

### Round 68: stand-ins for calls

`python tools/python/difftest_calls.py $SWG_EXE LIST NAME all` runs the same test for functions that stop in a call. Both sides get the same
stand-in for a function they both call, for calls through a class table and for Windows calls. The test compares the object and the arguments
of each call. Where both sides stop in the same function, that one gets a stand-in too, and the function runs again. Functions that differ run
once more without the stand-ins that only one side reaches, because our compiler builds some helpers in where the original calls them.

Some of the fillings hold only empty containers, so that loops over lists and trees end.

What the test cannot tell apart from a real difference: order of evaluation, rounding (x87 against SSE), padding, values that VC6 leaves unset
where a newer compiler clears them, and the flag 4 of a deleting destructor.

### Round 69: memory on demand

`DT_WILD=1` adds steps 33 to 50, in which memory appears at any address a function uses (`recomp/difftest/wild.h`). The test program is linked
with `/LARGEADDRESSAWARE` so that high addresses can be given too. See the round 69 section of
[matching by effect](2026-12-29-matching-by-effect.md).

### Round 70: shared ends

`DT_WILD=only` runs just steps 33 to 50. A throw, the call limit and a too large memory request are compared as ends when both sides reach the
same one. See the round 70 section of [matching by effect](2026-12-29-matching-by-effect.md).

### Round 71: order of the fillings

Steps 33 to 50 now begin with the fillings that hold valid or empty containers, and four time outs are allowed instead of two. Functions that
still cannot run can often be settled through a tested function with the same code. See the round 71 section of
[matching by effect](2026-12-29-matching-by-effect.md).

### Round 72: runtime data and library stand-ins

Both C libraries get per-thread data, locks and a fixed clock, and the same stand-ins for file, print and time functions. `abort` and similar ends
count like a throw. Steps 40 to 42 use memory in which every pointer chain ends. See the round 72 section of
[matching by effect](2026-12-29-matching-by-effect.md).

### Round 73: clean state and content

Both programs' data is restored before every filling, page by page. `DT_KEEP=1` switches that off. When the amounts of memory differ, the content is
compared along the pointers; `DT_BLOCKS=file` writes the blocks of both sides for such a case. A watchdog ends a process that makes no progress. See the
round 73 section of [matching by effect](2026-12-29-matching-by-effect.md).
