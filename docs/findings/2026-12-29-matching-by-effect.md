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

## Round 60: functions with loops

The effect of a function with a loop cannot be written down, and the method above had nearly run
out (32 proposals in another pass). For library functions the partner is now found by running it:

1. The candidates are the instances with the same member name that all matched callers of the
   original reach. On 488 hidden known pairs one candidate was left 284 times, always the right one. With
   several, the right one was among them 201 of 202 times.
2. A DLL built only for this holds all candidates, and every open function is run against each of its candidates.
3. It is accepted when exactly one agrees and none is left undecided. On the hidden pairs
   228 of 228 choices were right.

Twins that behave the same (a list of `Transceiver` pointers and a list of `TransceiverBase`
pointers) are separated by the number of arguments at the call and by whether the list comes from
`getGlobalReceiverInfo`. The hidden pairs hardly contain such twins, so these 119 matches, 16 more
chosen by the message type of their callers and 19 with fewer than three
decided runs are marked tentative.

446 matches were added, 292 of them strong.

**Mistakes found and corrected.**

- 138 search functions were matched to `_STL::find`. The calls push four arguments, so they are
  `_STL::__find`, as the list already said. Both do the same, so no
  test had shown it.
- About 300 provisional names said `clear` for a tree. Those that set up an exception
  frame are destructors, `~_Rb_tree`. This is why about 240 of them had found no partner.
- `map::lower_bound` and `_Rb_tree::lower_bound` cannot be told apart by running. A rule that chose the
  tree member was wrong four times out of five and is not used.

Result: 56,102 functions switched on, 156,473 of 167,669 list entries rebuilt. The world run and
the three runs of the character screen had no crash and no graphics error. The figure values were 1.5, 1.8 and 1.5.

## Round 61: order of calls, and sizes given back

**Order of calls.** Twins that behave the same are now told apart by where they are called. In each
matched caller, the calls with the same member name are listed in order on both sides. When the numbers
are equal, the position gives the partner. This agrees with 12,648 existing matches and
disagrees with 59. In the disagreements that were read, the existing match was right except for
`012E0CF0` and the pair `00943260` / `00403C30`, which are corrected.

302 functions were added, 195 of them marked tentative.

**Mistakes from earlier rounds, found by looking at sizes.** The side-by-side run had only checked that a block
was given back, not how large it was. It now adds up the size of the small blocks on both sides, also where our
compiler put the release inline. Over all functions switched on it found:

- 35 pairs from round 59 (70 functions) that were swapped with each other: `~_Vector_base` and `~_Rb_tree_base` of the same
  `Transceiver` type. Only exception clean-up code calls them, so normal play does not reach them.
- `004AED20` (48-byte tree nodes, matched to a function for 4-byte elements) is corrected.
- `00616BD0`, `00644880`, `0066FF10`, `0084C740` and `00E66810` had partners with another element size
  and are open again. For `00E66810` the right original of that partner is `004099A0`.

`tools/python/dealloc_size_check.py` reads the element size of each matched `deallocate` from both versions. All
973 agree, except one of ours where the script cannot read it.

**Two crashes.** With the old allow list and the new library the client crashed twice, each time through one new
match: `00F3F510` (68-byte elements against 2) and `006437C0` (a tree destructor matched
to `clear`). With all functions switched on both runs had passed. Only the old list makes our code jump back into the
newly matched originals, so this run stays part of every round. The second one was found by halving
the 302 new functions in 11 short runs. The comparison had missed both: it skipped the size when one side reported
none, and a harmless difference in the return value hid it. Both gaps are closed.

Result: 56,399 functions switched on, 156,770 of 167,669 list entries rebuilt. The world run and the three runs of the
character screen had no crash and no graphics error. The figure values were 1.5, 1.7 and 1.8.

## Round 62: the compiler's own settings, and the start-up table

**The target was built with Visual C++ 6.0** (see `2026-12-29-compiler-is-visual-c-6.md`). STLport arranges its
templates differently for that compiler. With the same switches in our build, the first matching pass gave 679 proposals, against 301 before.
1,057 existing matches got a new spelling.

**Start-up and shut-down code.** The table of start-up routines is ordered by source file, then by declaration.
Aligning it with ours named about 2,500 functions and corrected 165 older names. 31 of 646 source files had
another declaration order and are changed. `tools/python/static_order_check.py` checks this.

**Outside libraries.** 3,527 functions that are unchanged library code have the status `library`.

**Template helpers.** Four things found more partners:

- Position. Each source file occupies one stretch of the code. Same file and same effect, unique on both
  sides, agreed with 1,460 known pairs and disagreed with 6.
- Visual C++ 6.0 calls `p->~T()` through the deleting destructor. Following those calls finds destructors. A deleting
  destructor gets its name from the destructor it calls.
- Two habits of the old compiler change nothing and are ignored: the null check before a placement `new`, and the copy
  of an empty compare object.
- A second side-by-side run over 1,473 functions, with candidates from the source file and the callers.

138 list names had a wrong number of brackets, so the matcher could not read them.

**A real difference.** `_Tp()` clears the members of a class without its own constructor in today's compiler. The old one
left them alone. `__default_constructed` in STLport now does what the original did.

**Wrong matches taken out.** The size check rejected five, the static checks seven, the side-by-side comparison two
(`009C29B0`, 4-byte elements against 8, and `00A4AA40`). Matches chosen between equal candidates are marked `tentative`.

Result: 57,992 functions switched on, 160,895 of 167,669 list entries rebuilt, 3,527 library, 3,247 open. The world run and
the three runs of the character screen had no crash and no graphics error, also with the old allow list. The figure values were
8.3, 6.8 and 1.8. The two high values are another moment of the idle movement; the pictures show a whole figure.

## Round 63: the place in the calling function

**Lining up calls.** All calls of a function, in code order and with repeats, were compared with those of its partner.
Known pairs are fixed points between which the open calls must stand in the same order. The blocks that run when an
exception is thrown were compared in the same way. With a tenth of the known pairs hidden, about 95 of 100 answers were right.
This is the first method that tells empty functions apart.

**Common helpers had the wrong partner.** Several functions with the same code exist in the original. Our `~basic_string<char>`
had been tied to a copy with 3 callers, while the real one at `00401630` has 11,000 callers and was still open. The same was true
for eleven more symbols, among them `__copy_trivial`, the base class of the string and `vector::erase` for pointers. The
running client was not affected, because the code is the same. The names were wrong, and thousands of callers lacked a fixed point.
`align_calls.py` can now judge known pairs again, and this found them.

**Wide characters.** The 2004 build used `unsigned short` for them. Ours uses `char16_t`, for which STLport had no type
traits. It took the slow way for classes, and copy routines such as `__copy<char16_t const*, char16_t*, int>` did not exist.
`type_traits.h` now has both entries.

**Argument sizes.** Callers of an old-style function remove its arguments from the stack. Their number rules out candidates that
take more or fewer (`stack_args.py`). It explained five wrong matches of the first build of this round.

**What stays uncertain.** Template instances for pointers have the same code whatever the type. Where the callers reach several
such instances, one was chosen and the entry says `instance-uncertain:one-of-N`. Its code is right; the type may not be.
In the hidden-pair test the choice was right in 42% of these cases, against 95% with a clear lead.

**Wrong matches of this round, and how they were found.** The static checks found 9 and the side-by-side run found 13. In the first
game run with the old allow list the client crashed at the start. Halving the list of new functions, sixteen short runs, led to
`0049B350`: the destructor of the quest journal entry had been taken for a helper of a tree. Its row already said what it was.
Notes that begin with `binary-only:` now rule a match out.

**A returned value is part of what a function does.** The comparison of effects ignored it, so an empty function could be tied to
one that returns a member. For originals shorter than 5 bytes the code must now be the same, and a lone `ret` can only be a `void`
function or a destructor. On 4,674 known pairs this rule disagrees twice, and it took out 80 matches of this round.
A constructor returns `this`, so the empty functions first taken for allocator constructors are allocator destructors.

**Checks.** No new bad pair in the static checks. In the side-by-side run of the new functions the remaining differences
are known ones: values left in a register, members cleared by today's compiler, and stores to an object that is going away. World
run and three gate runs off screen passed, one of them with the old allow list.

## Round 64: functions the tools could not see

**Types of unnamed namespaces.** Today's compiler makes every function that uses a type from an unnamed namespace private to its
object file, and also the template functions made for such a type. All matching tools read only public symbols, so our versions
of these functions did not exist for them. `tools/python/export_anonymous.py` makes the names with `?A0x` public in the objects and in the
library before the matching reads them. It is only for the matching and the test library.

**The stream library of the bug reporter.** `ToolBugReporting.cpp` used today's C++ streams as a stand-in. It is now built with the
streams of STLport, and the compiled part of that library is bound to the original (`SWG_OWN_STREAMS`, `crt_bind.tsv`). About 80 open
functions got a version of ours. Two types had changed in the C library since 2004: the fields of `FILE` are hidden and
`mbstate_t` is a structure. STLport now has its own view of both.

**Names that belong to the neighbour.** `lower_bound` and `_M_lower_bound`, `find` and `_M_find`, and a pair constructor and
`_Construct` do almost the same. Several older names were swapped. The bytes that the function removes from the stack tell
them apart: a member that returns an iterator has a hidden argument.

**Trees labelled "clear".** About 60 functions with the provisional name `pc_stl_rbtree…_clear` also free the head node, so they are
destructors. The candidate search no longer trusts the role in a provisional name.

**More candidates.** With `TRIAL_MAX=32` up to 32 candidates per function run next to the original (before: 8).
`trial_assign.py` gives a function one of its equal candidates when nothing else can decide.

**Old rejections.** 79 pairs with the same name had been rejected in earlier rounds because of tool mistakes that are fixed now.
The list of rejected pairs needs a new test after each change of the rules.

**Wrong matches of this round.** The first two test builds contained 46 wrong ones, found by the static checks and the side-by-side
run. In 23 cases the partner was the neighbour with the similar name. One more came out in the game run with the old allow list: the
client crashed at the start because `010BCE00`, a tree insert with nodes of 20 bytes, was tied to one of ours with larger nodes.
Nineteen short runs that halve the list of new functions found it. The side-by-side run had seen the other size and reported an earlier,
harmless remark instead. It now always reports it. The total can also differ in correct functions, because today's compiler
leaves out temporary strings, so it only decides for small library functions.

**Two blind spots of the side-by-side run.** The next run with the old allow list still crashed. The second wrong pair, `01404EA0`, had returned
another value in every run. The report listed that and the selection did not count it, because functions without a result leave
anything in the register. Memory that only one side takes was not counted either: `00407180` takes a tree node and
was tied to an empty constructor. `judge_pairs.py` now reads the result type from the symbol and counts both.

**All pairs again.** The stricter rule was applied to all 60,000 pairs of the hook table. Of the new ones 15 more were wrong, and 8 of rounds 62
and 63 that were live, among them `004D31C0`, which returns the number 20,000 and had been taken for `vector::empty`. The remaining
reports are results in 8 or 16 bits, table look-ups out of range and conversions of numbers that are not valid.

**Two mistakes in our source, found the same way.** `PlayerCreatureController::shouldApplyAnimationDrivenLocomotion` returns true for an
object that is not a creature; ours returned false. `SwgCuiAvatarCreationHelper::finishCreation` removes the watcher itself from the
pool, not the pointer in it.

**What stays open.** A run in which the original does nothing proves nothing. About 90 of the new pairs are of this kind, and for
about 130 the run could not decide or does not cover them. Their names and sizes were compared by eye, and they stay `tentative`.

**Checks.** No new bad pair in the static checks. World run and three gate runs off screen passed, one of them with the old allow list.
163,024 functions are rebuilt, 3,518 belong to libraries, 1,127 are open, and 60,053 rebuilt functions run in the client.

## Round 65: callers, class tables and clean-up blocks

The side-by-side run cannot decide every function: loops over made-up memory often stop early, and an empty function does nothing at all.
This round used other evidence for those.

**Two-way call check** (`object_selection.py`, `call_check.py`). For each paired function the calls of the original are compared with ours,
in both directions. A call that ours never makes, also not inside an inlined function, is a difference in our source or a wrong partner.
Reading the list gave these corrections in our source:

- `SwgCuiTargets::update` shows the page for a target whose object is missing.
- `CuiRadialMenuManager::performMenuAction` asks for the hopper of the crafting station without an argument.
- `Object::lookAt_p` goes through `lookAt_o`, and `Vector::reflectIncoming` through `reflectOutgoing`.
- `ClientProceduralTerrainAppearance::isDay` falls back to its base class.
- `CollisionProperty::TemplateFlags` has three small test functions of its own.
- `SwgCuiOptGraphics.cpp` has its own functions for three default values.
- Smaller ones in `CreatureController`, `CuiObjectTextManager`, `SwgCuiCharacterSheet`, `GameMusicManager`, `TerrainGenerator` and `PvpData`.

Eighteen older partners were a sibling with the same code, for example the same template for another type. Their callers show the right one.

**One candidate left** (`weigh_candidates.py`). When the run is undecided, a candidate is kept only if our versions of all known callers
reach it and all known callees are reached by it. Of 69 functions with one candidate left, 59 were accepted after reading both bodies, 7 of them
with a neighbour of the proposed partner (`resize` for `erase`, `__unguarded_partition` for `__adjust_heap`). Ten were turned down.

**Class tables** (`class_tables.py`). A function in a table with run-time type data belongs to that class, and its slot gives the
name. The packet classes `FixedLogicalPacket<128>` to `<1024>` have no type data. Their four tables are known from `SetDataLen`.
A constructor that only stores a table is named after that table.

**Clean-up blocks** (`cleanup_blocks.py`, `cleanup_partners.py`). The empty destructors of allocators are called only from the blocks that run after an
exception. The handler number leads from the block to the function that owns it, and the member offset tells the third pointer of a
vector from an allocator on the stack. That names the type.

**Reading by callers.** After the automatic passes every remaining open function was read by hand: its pseudocode, its callers, and the
callees with their names. The caller's source usually shows the call, and with it the container and its type. These rules helped:

- **Two functions with the same code** are often a map member and the tree member it forwards to (`map::lower_bound` and
  `_Rb_tree::lower_bound`), a vector's destructor and its clear function, or `operator+=` and `append`. The old compiler put the small one
  inside the other, so both have the same instructions under two names.
- **A vector destructor that calls no base destructor** in its clean-up is `_M_clear`. The one with the clean-up is the destructor.
- **A "container destructor" that works at an offset inside `this`** is the destructor of a pair or a structure.
- **Containers of one type stay in a fixed order** in the file. One known neighbour gives the names of the row.
- **A name that does not exist in our library** is often a typedef: `WeightVector` is `vector<pair<int,int>>` in the symbol.
- **A map function that calls the node functions of another map** shows that the two maps were swapped. This was found for the table map
  and the callback map in `DataTableManager`.
- **A copy constructor of a structure can look like that of a pair.** `TypeInfo` starts with a `NetworkId`, so it was taken for
  `pair<NetworkId const,TypeInfo>`. The offset of the second member decides.

**Checks.** The library was linked four times. Each time the static checks and the side-by-side run named wrong matches (about 33 in all), and
most of those functions then got the right partner. One wrong match was a real difference: `NetworkHandler::onReceive` adds an empty
entry to its packet queue with `push_back()`, where we built an entry and copied it.

**Result.** 849 more functions have a partner. 279 functions are open, down from 1,127. Twenty of the matched ones are recorded as `same-body`: their
code is the same as that of a function already rebuilt, so the name rests on the callers, not on a comparison of their own.
Most of the open ones are template functions whose type is not known yet, or functions our library does not contain.

The game ran off screen with 60,786 replaced functions: once in the world and twice on the character screen, without a crash or a difference in the picture.
A third run on the character screen used the older list of functions with the new library and gave the same result.

## Round 66: siblings, twins and small source differences

**Swapped siblings.** In the old STLport `~vector` and `~_Vector_base` have an exception frame and `_M_clear` has none. The size a function
gives back, and the number of bytes it returns with, tell other siblings apart: `find` from `_M_find`, `map::insert` from
`insert_unique`, the allocator from its proxy. Entries that had the name of a neighbour were moved to the right one.

**Twins** (`deep_twins.py`). An open function is compared with every rebuilt one by machine code. Call targets that differ are compared the
same way. A twin shows what kind of function it is, and the callers show the type. 74 of the 223 functions that were open at that point
had a twin.

**Differences in our source.** An open function that is called from a rebuilt one, and for which our library has no name, often means that the
source differs. Corrected in this round:

- `CuiCraftManagerSimulator` sorts the schematics and uses `binary_search`.
- `SwgCuiStatusGround` looks up hidden states with an `int8`.
- `SwgCuiToolbar` makes its panes with the constructor that takes a count.
- `BitArray::setAllBits` takes a `bool`.
- `TravelManager` makes an empty `Route`, fills it in and then adds it to the list.
- `SwgCuiStatMigration` keeps its attributes in a structure of its own, not in `pair<int,int>`. The name of the structure is ours.
- `SwgCuiAttributeModifiers` has a map with a value type of its own. The original has separate map functions for it. The name and the
  member are ours, because the map is never filled.
- `NetworkHandler::IncomingData` has a destructor that is not inlined.
- `IMEManager` reads the language in a function of its own.

**Library functions.** Ten open functions are parts of STLport, the C runtime or import stubs, and are recorded as such.

**Same code, same type.** A few template functions exist twice for one type, once inlined into a caller and once not. The second one has the
name of the first and is recorded as `same-body`.

**Checks.** The library was linked four times. The checks named three wrong matches, all of them constructors. `0x012511A0` is the constructor of
`Route`, not of a vector. `0x0086C9E0` is `OrCondition::OrCondition`: it stores the class table of that class, and the caller makes the
object for the block `OR`. `0x0121AC80` makes the pair for the map of shared group data in `CustomizationManager`. For the last two a first
correction from the name alone was wrong again. The class table and the calls around the call site decided it.

**Result.** 115 functions are open, down from 279. Most of them are template functions whose type is not known, empty functions that nothing calls
by name, or copies whose name is already held by another function with the same code.

The final build ran off screen with 60,923 replaced functions, once in the world and twice on the character screen, and once more on the
character screen with the older list of 60,786. Nothing crashed. Two of the character pictures were outside the limits of the automatic
picture measure. By eye the figure and the scene are intact. In one the character stands in another idle pose with a hand at the chin. The
other shows no visible difference. The measure needs to allow for idle poses.

## Round 67: rebuilt functions that were not live

About 640 rebuilt functions were not used in the hybrid client, start-up functions not counted. This round looked at the reason for each group.

- **A static check that reports the address of an empty comparator is a false alarm.** 260 functions, most of them red-black tree functions, failed
  a check only because our compiler passes the address of an empty helper object where the original passes a copy. 181 of them agree in the
  side-by-side run. It could not decide the other 79, and those are accepted from their code. All are listed in `data/recomp/check_reviewed.tsv`.
- **An old deny list needs a new test after the layouts are corrected.** `WaveForm`, `Transform2d` and `PolySolver` (59 functions) had been
  switched off early in the project. 38 agree in the side-by-side run. The 18 undecided `WaveForm` functions were read against the original and
  show no difference in logic. The three polynomial solvers differ in the side-by-side run, which feeds them memory contents as numbers. A
  small program that maps the original's sections and calls its solvers with random numbers of ordinary size gives the same number of roots
  every time. The largest relative error is 1e-9 for the second and third degree and 1e-7 for the fourth.
- **`noinline` on a class template member also holds for its explicit specialisation.** The original keeps one constructor for each
  `UIStandardLoader<T>`, except for the text style manager, where it is expanded in the derived class. That one needs a specialisation of the
  whole class.
- **Stream classes.** The class tables, one base table and the locale identifiers of the STLport stream classes were read from their
  constructors and from `basic_ios::imbue`, then checked through the deleting destructor in the first slot of each class table.
- **Partners.** 119 small functions got a partner by name, through their deleting destructor or through a copy of an inline header function,
  and 29 deleting destructors had a partner in the library that was never entered. 57 functions were missing in the size list.

**Result.** 61,486 functions are live, up from 60,923. Of the 563 new ones, 416 agree in the side-by-side run and 143 could not be decided by it.
Four differ there: the three polynomial solvers and the deleting destructor of `IncomingData`, whose original clears a field of an object that is
about to be freed.

The final build ran off screen once in the world and three times on the character screen, one of these with the older list. Nothing crashed. Two
character pictures are over the limit of the picture measure because the idle pose differs. By eye they are intact.

## Round 68: functions that the side-by-side run could not decide

14,944 live functions stopped in a call or a loop when they ran on made-up memory. The test now gives both sides the same stand-in for such a
call and compares what is passed to it (see `2026-12-28-uninlined-build-and-difftest.md`). 10,270 of them agree, 478 differ and 4,196 are still
undecided.

The 478 were sorted by kind. The kinds that can point to a source error were read against the original, the rest was not read one by one.
Most differences come from the order of evaluation, rounding, padding or values that VC6 leaves unset. These were real:

- `SwgCuiAuctionListView::~SwgCuiAuctionListView` cleared a member that the original leaves alone.
- `DoorObject::DoorObject` set `m_wasOpen`, which the original never writes there.
- `SwgCuiChatWindow::onTabEditingCompleted` saved the settings only when the edited tab belonged to the window. The original always saves them.
- `AnimationEnvironment::~AnimationEnvironment` cleared the appearance pointer last and every map pointer as well. The original clears the
  appearance pointer first and leaves the map pointers.
- A receive function in `Connection.cpp` made a new `ReadIterator` from the stream. The original copies the iterator that the stream holds
  (0x012B7840).

**A failed check of the return size showed another one.** 0x00ADC850 and 0x00ADC8F0 take the object in `ecx` and remove four bytes from the
stack. They are the members `NebulaLightningData::get` and `put`, placed right after the constructor, and not free functions in the `Archive`
namespace. `NebulaLightningHitData` is built the same way. The separate archive file is gone.

**Wrong names found, to be corrected in the next round.** 0x0046E0F0 is `find_first_not_of` of the wide string and not
`Unicode::skipWhitespace`. 0x00AF0AF0 is `ChatOnDeleteAllPersistentMessages::isSuccess` and not `ChatPersistentMessageToClient::getData`.

**Result.** 61,490 functions are live, up from 61,486. The final build ran off screen once in the world and three times on the character screen,
one of these with the older list. Nothing crashed and the pictures are right.

## Round 69: memory on demand

4,195 rebuilt functions were still undecided after round 68. Most of them follow a pointer made of test data, for example a float or a
random word, and both sides stop there. The test now has one more stage, `recomp/difftest/wild.h`, switched on with `DT_WILD`. It is tried
only when no other stage gave an answer.

- A page appears wherever a function reads or writes. Its contents follow from the address and the filling, so both sides see the same.
- A null base is moved to a fixed low address.
- The pages of both sides are compared afterwards, like the rest of the memory.
- Every call through a pointer gets a stand-in, known by its target.

Differences that say nothing about the source are left out: the object of a call that does not take one, the list index -1 of the inlined
node pool for a size of zero, and pages reached through a register that nobody set.

| Result | Functions |
| --- | --- |
| agree | 2,333 |
| differ | 176 |
| undecided | 1,686 |

The differences were listed by kind. The suspicious ones were read against the original, the rest was not read one by one. Rounding,
overflow in float to int conversion, order of evaluation and values that VC6 leaves unset explain those that were read, except one:

- `UIBaseObject::~UIBaseObject` (0x010F2C60) wrote the debug marker `mDestroyed`. The original never writes it. The constructors already
  left it out.

**Names corrected.** 0x0046E0F0 is `find_first_not_of` of the wide string. 0x00AF0AF0 is `ChatOnDeleteAllPersistentMessages::isSuccess`.

**Held back by a check, now live.** Seven functions were compared by hand and are listed in `data/recomp/check_reviewed.tsv`: 0x008F3580,
0x009A6080, 0x00B9CDC0, 0x00BA6760, 0x00F48E30, 0x0120BFB0 and 0x01292C70.

**Result.** 61,499 functions are live, up from 61,490. The final build ran off screen once in the world and three times on the
character screen, one of these with the older list. Nothing crashed and the pictures are right.

## Round 70: ends that both sides share

The 1,686 functions left undecided by round 69 were sorted by the place where the test stops. The test was extended for the large groups:

- A thrown error, more than 400 calls and a request for too much memory count as an end when both sides end the same way. What happened
  before that point is compared.
- Calls through pointers inside functions that run for real get stand-ins too.
- Imports reached through a jump, such as those of the visibility library, are recognised as imports.
- More fillings hold only empty containers, so that loops over random memory end.
- `DT_WILD=only` skips the other stages, for functions that they hardly reach.

| Functions | Agree | Differ | Undecided |
| --- | --- | --- | --- |
| 1,686 left from round 69 | 1,050 | 100 | 536 |
| 10,953 tested only lightly before, mainly constructors and destructors | 8,604 | 1,165 | 1,184 |

The differences were sorted by kind and the suspicious ones read against the original. They were not all read one by one. Most of those read
come from the newer compiler: it clears values that VC6 leaves unset, checks array sizes for overflow, drops dead stores in destructors and
rounds differently. Five were real:

- `SwgCuiPersistentMessageComposer` (0x00D6D400) cleared `m_textMaxReached`. The original leaves it alone.
- `SwgCuiGroundRadar` (0x00F02770) cleared `m_blipImage` and `m_textHeight`. The original leaves both alone.
- `SwgCuiSkills2ProfessionGraph` (0x00FF2B60) did not clear its five arrays.
- `Connection` (0x012B6150) did not clear `m_currentFrame`. The other constructor (0x012B6810) does not do it in the original either.
- `UdpManager::CreateAndBindSocket` (0x012C1230) and `SendPortAlive` (0x012C2120) used option 4 for `IP_TTL`. The original was compiled
  with `winsock.h`, where it is 7.

**Result.** 61,499 functions are live, as before. The final build ran off screen once in the world and three times on the character screen.
Nothing crashed. The figure check gave 8.5, 1.2 and 1.8, and the first is above the limit of 6. All three runs used the same build and the
same list. In the pictures the figure of the first run stands in another idle pose and is otherwise intact.

## Round 71: proof through a tested function with the same code

Round 70 left 1,720 functions undecided (536 and 1,184). They were taken up in three ways.

**Another order of the test memory.** The fillings that hold valid or empty containers now come first, because two time outs used to end the
test before they were tried. Of the 1,720 functions, 442 agree, 147 differ and 1,131 stay undecided.

**Same code as a tested function.** `tools/python/effectmatch/twin_proof.py` looks for a function that was tested as equal and has the same
original body and the same body of ours, apart from addresses. The addresses that change must change together: the two calls have to be a known
pair, or lead to the same code again. This settles 604 of the 1,131, among them most tree functions, whose loops never end on random memory.
In 16 of the 604 the class table changes as well, and those rest on the class table map. Exception tables are not compared.

| Undecided functions | Count |
| --- | --- |
| Same code as a tested function | 604 |
| Same original code as a tested function, but ours differs or a called function is not a known pair | 49 |
| No tested function with the same original code | 478 |

The 478 were compared by the strings, fields and functions they use. The ones that stood out were read and none was a mistake. This is weaker
than a test: it would not notice a wrong condition.

**Fields that constructors write.** `tools/python/effectmatch/ctor_fields.py` lists the fields that only one side writes, for 5,612
constructors. Templates, network messages and strings were set aside, because the newer compiler clears values there that VC6 leaves unset. The
suspicious ones of the rest were read.

One mistake came out of the round. `SwgCuiTicketPurchase` (0x00D83C40) cleared `m_travelType`. The original leaves it alone.

The differences of the test were sorted by kind again and the suspicious ones read. The others are uninitialised memory, allocation order,
the counter that numbers objects, dead stores and rounding.

**Result.** 61,499 functions are live, as before. The final build ran off screen once in the world and three times on the character screen.
Nothing crashed. The figure check gave 14.5, 1.7 and 1.6, and the first is above the limit of 6: the figure held both arms out wide, which no
earlier picture showed. Two longer runs of the same build (60 pictures each) did not show it again. Five long runs of the original without any
rebuilt function (380 pictures) did: it is the end of a stretch, one of the random idle gestures. `hook_login_gate.py --extra-frames N`
takes such a series. A figure value above the limit has to be compared with a series of the original before it is called harmless or a fault.

## Round 72: errors that only one side raises

The 527 functions left without a test or a proof ran again with a better test: memory in which every pointer chain ends, working per-thread data,
locks and clock for both C libraries, the same stand-ins for C library calls, and `abort` counted as an end.

| Functions of the 527 | Final build |
| --- | --- |
| Agree | 248 |
| Differ | 34 |
| Undecided | 245 |

Three of the undecided are settled through a tested function with the same code. Of the 34 that differ, most were read and are equal: order of
evaluation, inlined helpers, stand-ins and memory that VC6 leaves unset. 0x00422E80, 0x005F0B70, 0x00D69660 and 0x012C2880 were read to the end in
round 73 and are equal.
A sample of 611 earlier tests was repeated. 14 newly differed. Nine were read and are equal, five agree fully when the real callees run.

Two mistakes came out of the round.

**Range errors of the library.** `__stl_throw_length_error` (0x012EB850) and `__stl_throw_out_of_range` (0x012EB610) throw C++ exceptions. Ours
printed a line and called `abort`, because the STLport headers do that unless `_STLP_EXTERN_RANGE_ERRORS` is set. They now live in
`stlport453/src/dll_main.cpp`. The 172 functions of the original that call the throw function were compared. No other missing throw was found among
those that have a rebuilt version.

**A size check that the original does not have.** The readers for strings (0x00439F60) and nested streams (0x00ADB5F0) take the payload straight
from the buffer. Ours read it through `ReadIterator::get`, which throws when the stated size exceeds the message. The comment in `Archive.h` said
the target does the same; the disassembly shows that it does not. The original is unsafe with damaged messages here, and so is the rebuilt code now.

The second one was hidden twice. The test had marked it as a difference in memory use, which is usually noise, and the list of throwing functions
showed a throw on both sides, though for different reasons. `tools/python/effectmatch/extra_throws.py` lists functions where only ours throws
directly. It does not find a throw in a callee or a second reason to throw, so that kind may still exist elsewhere.

**Lost pairs.** Making the range errors external changed what our compiler builds in, and 16 helpers lost their link to the original. They are
pinned in `pair_manual.tsv`. A second build was not usable, because it had reused the merged library of the round before.

**Result.** 61,499 functions are live, as before. The final build ran off screen once in the world and three times on the character screen, and
nothing crashed. The figure check gave 1.3, 10.0 and 1.7. The 10.0 is above the limit of 6: the figure had turned its head. A picture from the
long runs of the original shows the same pose (difference 0.83 in the head area).

## Round 73: differences in memory use

The size check of round 72 had been hidden among functions whose only difference was the amount of memory they take. 239 live functions were in that
group. The test now looks closer, and three gaps in it were closed.

- **Content.** When the amounts differ, the blocks are compared along the pointers that both sides leave behind, wherever the blocks lie.
- **Clean state.** The data sections and the start-up memory of both programs are write-protected. The first write to a page is noted, and all written
  pages are restored before the next filling. Before, state left by one function changed the answer for a later one, in both directions.
- **Protected copy.** The saved state is read-only, because a tested function may write anywhere.

The deeper test also hung now and then: a thread stopped while it held a system lock left the whole process waiting. A watchdog now ends the process
after 20 to 40 seconds without progress, and only the function it was working on loses its answer.

| Test | Newly answered and equal | Newly different |
| --- | --- | --- |
| Basic, 61,503 functions | 1,163 | 17 |
| Deeper, 4,195 functions | 1,266 | 275 |

Of the 239 functions, 182 agree, 53 differ and 4 are undecided. The newly different ones were sorted by cause, and the ones whose cause was not clear from
the kind of difference were read. Causes: values that VC6 leaves unset, evaluation order, helpers that our compiler builds in, page destructors, container
growth, and number printing. The last one is a property of the C library: VC6 prints 17 significant digits and three exponent digits
(`1e+009`), the current library prints all digits and two (`1e+09`). Not every function in the sorted groups was read on its own.

One mistake was found. `GameObjectTypes::install` (0x011B1EB0) fills its name table in another order than the lineage source and writes
`powerup_weapon_mine` twice. The resulting table is the same. Ours now follows the original.

Two comparisons of whole tables found nothing else. The scripts are `text_order.py`, `text_exists.py` and `name_tables.py` in `tools/python/effectmatch`.

- The texts of 1,454 functions that use two or more, in order and by existence.
- The names and numbers in 673 `install` functions. The differences left are texts that our compiler loads in pieces, and helpers built in on one side.

**Result.** 61,499 functions are live, as before. The final build ran off screen once in the world and three times on the character screen, and nothing
crashed. The figure check gave 1.1, 1.4 and 1.5 (limit 6).

## Round 74: missing functions and the last open ones (2026-12-30)

**Functions the inventory did not have.** The first list came from a disassembler, which leaves out most functions that nothing calls directly. A
scan for aligned code after the filler of each known function found 712 more. About 240 belong to the game and are tiny: getters, empty debug
functions, destructors of function-level statics. The rest are library functions, import thunks and closures. Their sizes are in
`data/target/functions.csv` with kind `unlisted`. About 28 small functions that our source did not have were written.

**Open functions.** 115 list entries had callers but no rebuilt partner. For each one, the list of what our build of its callers calls without a
known partner (`unpaired_callees.py`) named most of them. For clean-up pieces the unwind table gives the object (`unwind_owner.py`). Nine are
left: two exist only in the binary (`_2005` files), four fit a symbol that the reject list holds, and three have no matching symbol in our build.

**Source differences found on the way**

- `SwgCuiStatusGround::setTarget` looks for a pair of `CachedNetworkId` and `SwgCuiStatusGround *`, not for a converted pair.
- `DataTableWriter` has its own character search that accepts a null text (0x01404EA0; the name is ours).
- `PlaybackScriptTemplate::createThreadActions` uses `mem_fun` (0x00407490 is a pointer to a virtual member).
- `TerrainGenerator` has a static flag with a getter and a setter that nothing calls (0x019471D0; the name is ours).

**Wrong pairs corrected.** 0x0080D060 is `~OcclusionZone`, not `shared_ptr::dispose`. 0x012A05D0 erases pointers and 0x0129FF70 erases
`ObstacleInfo`; the first had the name of the second. 0x0070FDD0 is the clean-up of one static list and loads its own object, but it was paired with the
destructor itself, so at exit the hook ran on a random address. `self_loading.py` looks for this kind of error; there was no other.

Result: 61,730 functions switched on (232 more), 168,382 list entries. One world run and three runs of the character screen had no crash. The figure
check gave 6.8 with the old list and 1.7 and 7.2 with the new one (limit 6). The poses above the limit occur in recordings of the unchanged original.

## Round 75: checking round 74, and functions that were not switched on (2026-12-30)

**A wrong pair from round 74.** 0x0068A130 was live as `__uninitialized_copy` of `pair<NetworkId, string>`. The original assigns to existing strings
(it calls `_M_deallocate_block` and `assign`), so it is `__copy_ptrs`. The name had been chosen because the size of the return and the called functions
agreed, which is not enough. It was wrong in the published list of round 74 and is corrected here. The deeper comparison of all 232 functions that
round 74 switched on found it. A check of every live copy function for "original assigns, ours constructs" found no other.

**Functions with a rebuilt body that were not live.** Most lacked a pair because our compiler builds them in, because a static function of the same name
exists in several files, or because nothing calls them. 47 of them are live now. Ways that worked: a named namespace for each file's static
function, a definition outside the class for a function that VC6 kept, and the symbol of a twin with the same code.

**Source differences found**

- `snprintf` of the engine (0x00AA5980) uses `_vsnprintf`: it returns -1 for a text that is too long and does not end it. Ours used the C library's.
- 0x0053FC30 tests bit 14 of the ship state, `C_wingsOpened`. It was named `isDocking`; the name now is `hasOpenedWings` (the name is ours).
- 0x00B66020 is `TerrainGenerator::Layer::getProfileData`, 0x00771250 is `ShaderPrimitiveSetTemplate::getNumberOfShaderPrimitiveTemplates`.

**Functions that no test decides.** 199 of the live functions. Their texts, data offsets, called functions and signed or unsigned comparisons were
compared by script, and about 20 bodies were read. That gave three small differences, to be corrected in the next build: the key count of the map reader
in `Archive.h` and the loop in `BitArray::empty` are unsigned, and `WorldSnapshotReaderWriter::load` uses `sprintf`.

Result: 61,777 functions switched on (47 more). One world run and three runs of the character screen had no crash. The figure check gave 2.1 with the
old list and 1.3 and 6.6 with the new one (limit 6). The pose of the last run occurs in recordings of the unchanged original (difference 1.9).

## Round 76: signed or unsigned, and how characters are read

All live functions were compared by script for signed against unsigned comparisons, the sign of small loads and divisions, and the way characters are
widened before `tolower` and similar calls. No test had shown these differences.

**Corrected**

- The map reader in `Archive.h` (0x006A9030) and `BitArray::empty` (0x00AA6FB0) count unsigned. `Archive.h` exists twice, as a public and as a source
  header, and the client uses the public one.
- `WorldSnapshotReaderWriter::load` (0x00B97D90) uses `sprintf`.
- The time checks of the knowledge base page (0x01078D30, 0x01079060, 0x01079210) and of `AwayFromKeyBoardManager::alter` (0x005A8290) are unsigned.
- `CuiSkillManager::setExpMonitorSkill` (0x008B0930) and `getExpMonitorSkillObject` (0x008B0AA0) do not test for a negative index.
- `SwgCuiNewMacro::OnButtonPressed` (0x00FB6C80) lowers the wide text itself, again for every forbidden command. Ours lowered the UTF-8 text once.

**Nine empty functions** were missing from the list. One is `FloorMesh::drawDebugShapes` (0x01279E60). Nothing refers to the other eight. Their rows
have provisional names, and the neighbours in the source order give a probable name in the evidence column.

Result: 61,778 functions switched on (one more). One world run and five runs of the character screen had no crash. The figure check gave 1.7 with the
old list and 1.3, 7.1, 11.4 and 11.4 with the new one (limit 6). In the last three the figure looks aside. Recordings of the unchanged original show the
same poses (difference 2.3 and 5.9), with the same share of dark points (3.3 %), so this is not counted as a defect.

## Round 77: numbers passed to calls, and null tests

The functions whose test results differ were compared once more by script: strings, member offsets, called functions, bucket counts of hash tables,
constants pushed for calls, decimal numbers, constant start values of members, global variables, and null tests before calls.

**Corrected**

- `DataTable` (0x00B8DE50) asks for 17 buckets for its column map (0x00B8DF01), not for the default 100. This also explains the different memory use of
  0x00B8DE50 and 0x01402000 in the tests (212 against 772 bytes).
- `NonTrackingProjectile` (0x00602180) collides with the flags 0x00FD (0x00602248). Ours also had `CF_skeletal`.
- `InitializeOperatingSystem` of the UDP library (0x012C08F0) asks for Winsock 1.1, not 2.2.
- `CuiMediator::ReleaserFunctor` does not test for null (0x00A7B8F0, 0x00D2C050, 0x00D442C0).
- `SwgCuiLoginScreen` (0x00C8D5D0) takes the random server index with a signed division.

No other real difference was found among the hits that were read. Most of them come from inlining, folded constants and merged loops.

Result: 61,778 functions switched on (unchanged). The corrected functions that the side-by-side test can run gave the same results as the target, apart
from two window destructors with a known test artefact. `InitializeOperatingSystem` could not be compared this way. One world run and six runs of the
character screen had no crash (figure difference 1.1 to 1.5, limit 6).

## Round 78: the undecided functions and the last open ones

The tests cannot decide 198 live functions, because they end, loop or need devices on one or both sides. Their called functions, member offsets and
constants were compared by script. Nearly all differences in the lists are inlining or runtime library names. Those that did not look like it were read
(`Os::update`, `PlayerMusicManager::remove`, `CuiLayer::EngineCanvas::RenderLineStrip`, `collisionDetectionOnHit`, `IMEManager::ResendCharacter`), and
they agree.

**The last four open functions**

- 0x0089ADA0 is the copy constructor of `CuiLoginManagerAvatarInfo`. The compiler makes it.
- 0x006E0DC0 is the start-up code of `s_defaultInputSchemeTypes`, which our source already had as an array of three strings.
- 0x010FF060 is a member of `UIPage` that nothing calls. It tells whether the page has a visible widget. The name `HasVisibleWidget` is ours.
- 0x004FF610 is a second copy of the element-wise copy at 0x004E30C0. The reason for the second copy is not known.

Eight empty functions without a certain name are left.

**Result.** The build has no errors. 61,780 functions are live, two more than before. 0x004FF610 and 0x010FF060 agree with the original in the
side-by-side test. The build ran off screen once in the world and three times on the character screen without a crash. The figure check gave 1.8, 10.3
and 1.8. The pose of the second run was found in a series of the original without rebuilt functions (difference 0.88), so it is an idle gesture.

The 199 live functions without a test result are 143 of the game and engine, 32 of STLport, 14 made by the compiler and 10 of the libraries under
`external/3rd` (five of those are the network library and three the interface library). The split uses the recorded source file and name.

## Round 79: the functions whose test showed a difference

1,187 live functions had a test with a difference and none without one. They ran again with the present build and the present test, in which
every pointer chain ends. 245 now agree, so 942 are left.

- 381 of the 942 are destructors in which the original clears a member that is never read again. The modern compiler leaves such stores out.
- For the others, the first difference of each was sorted by kind. About 30 whose difference could have been a mistake in the source were read against
  the original, some of them only in the part that the test pointed at. No mistake was found. The causes were: `value()` of built-in types, which
  VC6 leaves unset; the wider number range of the x87 unit, where our SSE code gives 0, infinity or no number; copies of temporaries; order of
  evaluation; and padding bytes.
- The rest of the 942 is not proven. The static comparisons of rounds 75 to 77 covered them, but nobody has read each one.

No C++ source was changed in this round.

### Twelve names taken off the block list

`data/recomp/pair_bad.txt` blocks a symbol, not a match. A symbol that was once matched to a wrong address stays blocked after it has been
matched to the right one. Six of these twelve date from round 41, when `_Rb_tree::erase(key)` had been matched to `erase(iterator)`. The reasons for the
others were not written down one by one.

- Removed: the symbols of 00543AA0, 005578D0, 006445A0, 007D8530, 00A0F040, 00A2F1C0, 00AC2EB0, 00AE83B0, 00D9F0F0, 00EA7700, 01211F30, 01411950.
- All twelve agree with the original in the side-by-side test, plain and with stand-ins and random memory. For 00543AA0 and 01411950 that holds up
  to the point where both the original and the copy stop on the test memory. In 01411950 only two runs gave a result.
- Full rebuild: no errors; the candidate list grew by exactly these twelve. One world run and two character-screen runs with them on: no crash,
  pictures as before. The live list now has 61,792 functions.
- Still blocked: 0071D3E0, 00FEE200 and 011E1080 have never given a test result. 0089ADA0 differs in its only test.

### Second reading of the differing functions

Another 30 or so were compared with the source, most of them only in the part shown by the first page of the pseudocode. No mistake was found.
Further harmless causes: a result pointer that overlaps an argument in the test memory, so the order of reads and writes shows
(005786E0, 013ED900); a `bool` argument other than 0 or 1 stored in a bit field (00B222E0, 00B22B60); the order in which
arguments are evaluated (00765920). For 010EED40 both sides make the same first search; the cause of the one differing run was not settled.

### Third reading of the differing functions

About 110 more were looked at on 2027-01-01 (local time): collision, terrain, interface, clean-up code, and every row where only one side made a call
or wrote an output that stood out. For some only the first page of the pseudocode was compared, and for a few our source was not at hand,
so this is a search for mistakes and not a proof of equality. The rest of the list is covered by the fourth reading below.

One real source difference was found, kept on purpose:

- 012A2D70 `IntersectSegSeg`, 012A2E00 `IntersectLineSeg`, 012A2E70 `IntersectRaySeg` (observed in the disassembly): the original does not
  initialise its two temporaries. They share the stack slots of the first two arguments. When the lines are parallel, `IntersectLineLine`
  writes nothing and the original goes on with the argument pointers read as floats. For ordinary 32-bit stack and heap addresses these are tiny positive numbers
  (inferred), so the result is a hit at about 0. Our source starts both at 0 and gives a hit at exactly 0. The two direct callers of
  `IntersectLineSeg`, both in `FloorMesh.cpp`, treat these alike. Without the 0 our compiler would leave unrelated stack contents there.

Causes seen for the others:

- a `bool` argument other than 0 or 1 (00B353A0 `setState`: 1 and 9);
- last-digit rounding or cancellation (00585C30, 012A1E20, 006DBA20 with large angles);
- float to integer overflow (00B9A780, 01107940);
- an index outside the table (00866DB0);
- the upper bytes of a pushed `bool` (0063F6C0);
- a helper that our compiler inlines, where the original calls it (00BF99C0).

008479B0 looks like `6 - x / 60` in the disassembly, but the factor before it is -1440, so it equals our `6 + x / 60`. Our compiler does the same.

### Fourth reading of the differing functions

- 18 more rows were read by hand, again partly only the first page. No mistake was found.
- For the last 165 rows a script listed the game functions that each side calls (standard library, allocation and destructor calls left out).
  26 rows call the same functions. The other 139 differ in their lists. Most of these look like small helpers that one compiler
  inlines and the other calls. That is a judgement from the lists, not a check of each body.
- The rows that did not look like that were read: 00413490 `Audio::queueSample`, 006DEE40 `renderLineList`, 013EB4E0 `setCornerC`,
  009C6C90 `positionMediator` and 00759330 `drawBox` (corner order and all 24 indices compared). They agree with our source.
- 00FD5F80 `SwgCuiAllTargets::update` seems to hand the camera to its sort in the pseudocode. The disassembly of the sort compares the raw
  pointers, so the extra argument is the empty `less<Object *>` object and holds a leftover word.

So no source change came out of the four readings. About 160 rows have only the comparison of call lists behind them.

Two older questions are closed by comparing both bodies:

- 00AC58B0 `MessageManager::Data::~Data`: both sides destroy the callback table and then the receiver table. The original has the two
  destructors inlined, ours calls them.
- 00423690 `Game::remove`: the original does not unregister `reportNetworkTraffic` either, although `Game::install` registers it. Our source keeps this.
