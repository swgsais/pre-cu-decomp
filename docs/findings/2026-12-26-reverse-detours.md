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

## Later the same day: more functions get a pair

`gen_hooks.py` left out four groups of rebuilt functions for reasons that had nothing to do
with their code. Each group now gets a library symbol:

- **Overloads.** `tools/python/hook_overload_pairs.py` pairs the members of a name group by
  their argument bytes: the group must have as many registry rows as library symbols, each
  function must return with a single `ret N`, and all N must differ. 430 groups match, 887
  functions (`data/recomp/overload_pairs.tsv`). The pairing rests on argument bytes only.
- **Deleting destructors.** The registry name `X::deleting_destructor` is the compiler's scalar
  deleting destructor (`??_G`). The linker's vector form (`??_E`) is an alias at the same
  address and is accepted in the reverse list. About 1,460 rows.
- **Spelling.** Registry names and undecorated symbols differ in spacing (`> >`, ` *`) and in
  the name of the wide character type. Names are now compared without those differences
  (about 680 rows).
- **Denied libraries.** `data/recomp/hook_deny_libs.txt` switched off four libraries wholesale
  (graphics, particles, skeletal animation, audio) before the static checks existed. The list
  is empty now; their hooks go through the same checks and group tests as all others.

Hook table: 11,206 to 15,767 entries; 22,830 reverse pairs. Login gate with the earlier live
set on this build: passed (5,422 allowed, 17,437 jump to the original, figure difference 2.1).
9,614 table entries pass every static check and wait for group testing.

## Pairs from call sites

`tools/python/hook_call_pairs.py` pairs functions that names alone could not: for every paired
function it lists the ordered call targets of the original and the ordered callee symbols of
the rebuilt copy, splits both at callees that are already paired, and lets each stretch of equal
length vote. Checks per accepted pair: two votes with 80% agreement (or one vote when the
registry already has the same name at that address), the address starts a function of no other
pair, and both sides remove the same argument bytes.

Measured with a fifth of the known pairs hidden: 423 of 425 predictions for hidden pairs were
right. Of the 584 pairs found with two or more votes, the registry had the same name at the
address for 466, another name for 36 (dropped), and no name for 82.

Result (`data/recomp/call_pairs.tsv`): 1,124 pairs. 536 resolve a `reconstructed` registry row
that was ambiguous by name and can be hooked, 227 only send calls to the original, 361 give an
address to symbols the library declares but does not define.

Also new: calls to functions the original imports (dpvs.dll, mss32.dll) go through the
original's import table (`data/recomp/import_map.tsv`, read from the import directory by
`tools/python/hook_import_map.py`). Before, such calls ended in a trap stub.

## Loader order: bind before the reverse detours

Observed on the first build with 4,624 bound data symbols: the client crashed in start-up with
`eip=0F701550`, called from `SetupSharedMath::install` (ours, live). The call went to our
`ConfigSharedMath::install`, which has a reverse detour to 0x00AC1550.

Cause: the loader wrote the reverse detours first and bound data second. A reverse detour
overwrites the first 5 bytes of a rebuilt function. Those bytes can hold an address fixup
(`mov eax, [global]`), which stays listed in the relocation table. The bind pass walks that
table, read the jump displacement as an address and, because the value happened to fall inside
a bound symbol, rewrote it. The more data symbols are bound, the more likely this is.

Fix (`recomp/hooks/hook_main.cpp`): bind first, then write the reverse detours.

Result: login check passes with 5,422 live functions (figure difference 1.5), and with the 497
functions the fourth test wave accepted (5,919 live, figure difference 1.0). Two functions failed
that wave and are parked: `Archive::AutoArray<LoginClusterStatus_ClusterData>::unpack`
(0x00AECDB0) and `Archive::AutoVariable<ChatAvatarId>::deleting_destructor` (0x00AF1110).

Numbers of this build: hook table 19,021 rows, 12,858 candidates before the promotion,
696 failing a static check, 25,804 reverse pairs, 4,624 of 4,727 data symbols bound.
