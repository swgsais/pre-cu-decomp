# Data binding: rebuilt code uses the original's global variables

Date: 2026-12-26. Target: SwgClient_r 0.0.119.798 (SHA-256 in `config/target.lock.json`).

## Problem

After the reverse detours (`2026-12-26-reverse-detours.md`) the largest group of rejected hooks
was functions that use a global variable of the rebuilt library directly. The hook DLL has its
own copy of every global, and that copy is never initialised (the DLL has no static
initialisers), while the original process keeps the live value in its own copy.

Measured on paired functions before this change: 3,641 rejected for direct library data only,
4,103 for data plus a callee without a pair, 1,043 for a vtable only, 1,642 for a callee without
a pair only.

## Change

1. `tools/python/hook_global_map.py` infers where each library data symbol lives in the
   original. For every paired function it lists, in order, the distinct absolute addresses in
   writable sections that the original uses, and the distinct (symbol, addend) data relocations
   of the rebuilt copy. When exactly one unknown is left on each side after removing symbols
   already mapped, that is one vote. A symbol is mapped with two or more votes of which at least
   80% agree. Result in `data/recomp/global_map.tsv`: 1,239 symbols, no symbol with a
   disagreeing vote, one address claimed twice (those rows are not used).
2. `data/recomp/global_manual.tsv` holds symbols placed by reading disassembly, with the
   evidence per row. It starts with the four variables of the STLport node allocator
   (free lists, lock, spin counters), read from `__node_alloc::_M_allocate` at 0x012EA770.
3. `tools/python/hook_bind_list.py` turns the two files and the linker map into
   `dll-rva size original-va` lines. The hook DLL reads that file (environment variable
   `SWGRECOMP_BIND`) at start, walks its own base relocations and rewrites every absolute
   reference that points into a bound symbol so that it points at the original's address.
4. `hook_safety.py` takes the list of bound symbols as its fifth argument and no longer rejects
   a function for using one. It also ignores type descriptors (`??_R0`), which compare by name.

The map is inferred, not observed. A wrong row makes rebuilt code read or write the wrong
global. The checks so far: no symbol has votes for two addresses, and the login gate passes.

## Limits

- The size of a bound symbol is taken as the distance to the next symbol in the linker map
  (at most 0x4000). A reference past the true end of an object would be rebound too.
- Constants (`Vector::zero`, `Unicode::emptyString`) are not mapped: the vote looks only at
  writable sections. 71 paired functions are rejected only for `Vector::zero`.
- Vtables are not bound. 1,085 paired functions (constructors and destructors) are rejected
  only because they store a library vtable.

## Result

- 1,174 of 1,240 mapped symbols are present in the DLL; 156,336 references are rewritten.
- Hook table: 6,470 to 8,551 entries.
- Group testing of the earlier 2,535 candidates outside the `ui` library (96 gate runs,
  halving a group when it fails): 2,530 accepted. Five break the login and are parked with
  reason `gate`: `StdioFile::close` 0x012DFC90, `Thread::start` 0x00B8D550,
  `UdpManager::EstablishConnection` 0x012C1990, `Unicode::toLowerWide` 0x01193020,
  `Unicode::toUpperWide` 0x01193040.
- Login gate on the build with data binding and the new live set: passed (5,420 allowed,
  5,404 installed, 9,515 rebuilt functions jump to the original, figure difference 2.1).
- 2,852 further table entries pass every static check and wait for group testing.
