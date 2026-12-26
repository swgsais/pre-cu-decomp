# Reverse detours: rebuilt functions that are not live run the original

Date: 2026-12-26. Target: SwgClient_r 0.0.119.798 (SHA-256 in `config/target.lock.json`).

## Problem

`hook_safety.py` walks every function a hook can reach inside the rebuilt library and rejects
the hook when any of them uses writable data of the library, because the original process has
its own copy of that data. About 12,000 functions were rejected only because they reach the
memory manager, the STLport node allocator, the report and fatal handlers or the per-thread
data, usually many calls deep.

Measured on the library of this date (45,335 functions): 12,288 safe, 18,679 unsafe through data
only, 8,393 through data and a vtable, 1,415 through a vtable only.

## Change

A rebuilt function with exactly one registry row and one library symbol is a *pair*
(`gen_hooks.py --pairs-only` writes `build/hooks/pairs.txt`; 21,193 pairs).

- At start the hook DLL reads `SWGRECOMP_REV`, a list of `dll-rva original-va`. For every pair
  whose original is not hooked in this run, it writes a jump at the start of the rebuilt copy to
  the original. A live hook that calls such a function runs the original code on the original's
  data.
- `hook_safety.py` takes the pair list and ends its walk at a pair. Only the hooked function
  itself, and callees that have no pair, must be free of library data.
- The DLL links with `/OPT:NOICF`, so each rebuilt function keeps its own body.
- A pair whose rebuilt copy pops a different number of argument bytes than the original
  (`hook_ret_check.py --rev`) is listed in `data/recomp/pair_bad.txt` (69 pairs). It is not a
  boundary and gets no jump, because its callers were compiled for the rebuilt signature.

This also closes a gap: a parked hook used to stay reachable from live hooks through direct
calls inside the DLL. It now jumps to the original.

## Result

- Hook table: 3,818 to 6,470 entries. 13,884 pairs are present in the DLL.
- Login gate with the earlier live set and the reverse jumps: passed (2,867 live, 11,017 jump to
  the original, figure difference 1.4).
- 3,389 new table entries pass the field, slot, argument-byte and unresolved-call checks and are
  candidates. They go live in batches after the login gate.
- The unresolved-call check now follows calls through unpaired functions. It parked 8 more live
  hooks.

## Still blocking (paired functions, inferred from relocations)

- 3,641 use library data directly; 4,103 more also reach it through an unpaired callee. Binding
  those data symbols to the original addresses is the next step.
- 1,043 only reference a vtable (constructors and destructors).
- 1,642 only reach an unpaired callee, mostly overloads the pairing cannot tell apart.
