# 2026-11-27: roles for groups of code-identical functions

## Observation

Of the 36,055 non-trivial functions without a name, 24,949 sat in groups with
an identical address-independent code hash (13,229 distinct hashes for the
whole set). The 100 largest groups hold 16,703 functions. These are template
and inline bodies the compiler emitted once per element type or per class:
STLport containers, per-class `MemoryBlockManager` operators and
`MessageDispatch::Transceiver` members.

## Method

`data/crosswalk/code_group_roles.csv` records, for one reviewed
representative per group, what the code does. `tools/python/code_group_names.py`
gives every unnamed function with the same code hash the provisional name
`pc_<area>_<role>_<VA>`.

44 representatives reviewed from decompiler output, 40 roles, **11,043
functions** named. Largest: `_Vector_base` destructor for 4-byte elements
(1,189), unrolled `find` over 4-byte elements (568), `_Rb_tree::clear` for
0x14-byte nodes (564), `_Rb_tree::find` with an unsigned key (562).

Evidence `code-group:<representative>;members=N`, confidence `tentative`.

## What the names do and do not say

Identical code is identical behaviour, so the role holds for every member.
Which container instance or class a member belongs to is not known and not
claimed; that needs the caller (the owning class's method) and is the next
step. Groups whose body is too generic to carry a role (store one pointer,
return the argument) were left unnamed.

## Second batch

A further 44 representatives (more `_Rb_tree` node sizes and key types,
`_String_base` and `_Vector_base` destructors by element size, allocator
`deallocate` by element size) name 1,646 more functions: 88 representatives
and 12,689 functions in total. Among the 400 largest groups, 312 groups with
7,627 functions are still unreviewed.

## Totals

| Non-trivial functions (155,199) | Count | Share |
|---|---|---|
| Original qualified name | 18,630 | 12.0% |
| Provisional role name | 113,203 | 72.9% |
| Unnamed | 23,366 | 15.1% |

## Third batch, deleting destructors and runtime helpers

- 24 more representatives name 465 functions (112 representatives, 13,154
  functions in total).
- **Deleting destructors by shape.** A function whose code hash equals that
  of known `X::deleting_destructor` functions, and whose only callee besides
  `operator delete` is a named `C::~C`, is `C::deleting_destructor`. 191
  original names, evidence `deleting-dtor-shape;calls=<VA>`.
- Nine hot runtime functions were identified by how every caller uses them
  and given provisional names: `operator new` (`0x00AC15C0`), `operator
  delete` (`0x00AC1640`, called by 1,779 deleting destructors), STLport
  `__node_alloc` allocate and deallocate, `memmove`, `atexit`,
  `__RTDynamicCast`, and the `_Rb_tree` rebalance and increment helpers.

Non-trivial functions after this batch: 18,853 with an original name (12.1%),
113,677 with a provisional role name (73.2%), 22,669 unnamed (14.6%).

## Fourth and fifth batches

173 representatives in total. The fourth batch (3,506 functions) includes
compiler-generated shapes (scalar deleting destructors, adjustor thunks,
vftable-setting destructor bodies, function-local static getters) and ten
generic accessor bodies whose role is only what the few instructions do
(`this[0] = arg`, `return arg`); those say nothing about the owning class and
are marked "class not identified" in the table. The fifth batch (524) is more
STLport container code by node and element size.

Non-trivial functions now: 18,881 with an original name (12.2%),
117,709 with a provisional role name (75.8%), 18,609 unnamed
(12.0%).

## Hot runtime and STL helpers

The unnamed functions with the most callers were reviewed directly: 263 had
50 or more callers. 39 representatives were added (240 in total), naming 82
functions, among them `__CxxFrameHandler` (32,210 callers, every
`__ehhandler` stub), `allocator<char>::deallocate` (two copies, 27,698
callers), `basic_string<char>(const char*)` (6,159), `__stl_throw_length_error`
(5,657), the `_Rb_tree` rebalance and decrement helpers, `malloc`, `free`,
`__ftol` and `__CxxThrowException`. Four engine functions got original names
at `tentative` (`BaseWatcher::BaseWatcher`,
`MessageDispatch::TransceiverBase::TransceiverBase`,
`WatchedByList::addWatcher` and `removeWatcher`).

These do not raise the count much, but they are the names that make every
other decompiled function readable.
