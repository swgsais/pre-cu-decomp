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

## Later the same day: vtables, constants, named helpers

- **Vtables.** `tools/python/hook_vtable_map.py` maps the DLL's vtable symbols to the original's
  vtables through `data/rtti/` (class name; for a class with several vtables, the base named in
  the symbol and that base's offset). 2,020 of 2,325 are mapped (`data/recomp/vtable_map.tsv`);
  303 classes have no vtable in the original. A bound vtable is rewritten at its first slot
  only. `hook_safety.py` no longer rejects a function for storing a bound vtable, so rebuilt
  constructors and destructors put the original's vtable into the object.
- **Second mapping stage.** A symbol that never stands alone is mapped to the one address that
  at least 90% of its paired users also use (63 symbols). The ten `Vector` constants were placed
  by hand from their static initialisers (0x00AB59E0 to 0x00AB5BA0), which agreed with the two
  the vote had already found (`unitY`, `xyz111`).
- **Overlap guard.** `hook_bind_list.py` drops two mapped symbols when the first one, with the
  size it has in the DLL, would reach into the second one's original address (87 symbols, most
  of them `UILowerString` objects, whose rebuilt layout is known to be larger).
- **Named helpers as pairs.** A registry row that is only named, with a strong or confirmed name
  and exactly one library symbol, now also counts as a pair for the reverse list (never as a
  hook). This sends the inline STLport helpers to the original; `__node_alloc::allocate` alone
  stood in the way of about 1,700 functions. Two rows that carried that name by mistake were
  renamed (0x0068A330 and 0x0067D490 are the member forms: `ret 4` and `ret 8`).
- Hook table after these steps: 11,206 entries. Login gate on this build with the runtime
  started: passed (5,422 allowed, 5,414 installed, 10,841 jump to the original, 3,174 symbols
  bound).
