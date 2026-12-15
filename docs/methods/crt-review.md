# Naming statically linked C runtime functions

The binary is SwgClient_r-0.0.119.798.exe (x86 PE, image base 0x400000). It
was built with Microsoft Visual C++ 6.0 and links the multithreaded static C
runtime (libcmt), plus the C++ support library (libcpmt). No library file is
available to match signatures against. Name each function from its body,
using what you know of the VC6 CRT sources (for example `_output`,
`_flsbuf`, `_getbuf`, `__sbh_alloc_block`, `_heap_alloc`, `_lock`/`_unlock`,
`_mtinitlocknum`, `__crtLCMapStringA`, `_setmbcp`, `_isctype`, `strtol`,
`_fltin`, `__strgtold12`, `_cfltcvt`, `_ftol`, `_chkstk`, `_aulldiv`,
`_EH_prolog`, `__CxxFrameHandler`, `_CxxThrowException`, `type_info::name`,
`std::_Lockit::_Lockit`).

## Input

A chunk file, `<decomp-vault>/work/crt/crt-NN.json`, holds `range` and
`sequence`. The sequence lists every function in the address range, in
address order. Each entry has `va`, `size`, `thunk`, `name` (empty when
unnamed; `pc_...` is a provisional role name; other names are already
established, and give you context), `evidence` and `c`, the path of the
decompiled C.

Callers and callees: `<decomp-vault>/raw-exports/call-graph.tsv` has
columns `entry` and a list of callee VAs. Grep for a VA (8 hex digits, no
`0x`) to find its callers.

String literals: `<decomp-vault>/raw-exports/function-strings.tsv`.

Disassembly, for when the decompiled C is missing or unclear:

```
llvm-objdump-19 -d --start-address=0x... --stop-address=0x... <decomp-vault>/inputs/SwgClient_r-0.0.119.798.exe
```

The CRT is linked in object-file order, so neighbouring functions usually
come from the same CRT source file (`output.c`, `_flsbuf.c`, `sbheap.c`, and
so on). Use that to tell near-identical functions apart.

## Output

Write `<decomp-vault>/work/crt/crt-NN.tsv` with exactly these
tab-separated columns:

```
va	name	confidence	crt_file	evidence
```

- One row for every unnamed or `pc_` entry in the chunk.
- `name`: the CRT symbol without the leading underscore that the compiler
  adds to C names. Write `_output` as `_output` and `malloc` as `malloc`
  (keep the CRT's own underscores). C++ names are qualified, such as
  `std::_Lockit::_Lockit` or `type_info::operator==`. Leave `name` empty when
  you cannot tell.
- `confidence`: `strong` when the body identifies it (a distinctive constant,
  a string, a known structure layout such as FILE `_flag`, `_cnt`, `_ptr` or
  the `_pctype` table, or a characteristic call pattern), `tentative` when it
  rests mostly on position or on a generic body, `unknown` with an empty name.
- `crt_file`: the VC6 CRT source file, if you know it (`output.c`), else
  empty.
- `evidence`: a short justification.

Also check the names that are already established inside your chunk. If one
is clearly wrong, for example an engine C++ name on a CRT body, add a row for
it with the correct CRT name and evidence that starts with `correction:`.

Do not modify anything else and do not run git. Keep any helper scripts under
/tmp and delete them when done. Reply with counts (strong, tentative,
unknown, corrections) and the CRT source files the chunk covers.
