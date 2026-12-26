# Original callers that keep a value in ECX or EDX across a call

Date: 2026-12-26. Target: SwgClient_r 0.0.119.798 (SHA-256 in `config/target.lock.json`).

## Observation

`Unicode::toLowerWide` (0x01193020) and `Unicode::toUpperWide` (0x01193040) broke the login gate
as hooks although they pass the field, slot and argument-byte checks. The crash is in the
original caller, `Unicode::toLower`:

```
011930DE call 0x1193020      ; Unicode::toLowerWide
011930E3 mov word ptr [ecx], ax
011930E6 add ecx, 2
```

The caller keeps its loop pointer in ECX across the call. The calling convention lets a callee
destroy ECX and EDX, but the original callee does not touch them, and the original compiler
used that (whole-program optimisation). The rebuilt replacement is compiled on its own and
overwrites ECX.

## Check

`tools/python/hook_reg_check.py` reports a hook when all three hold:

1. after some direct call site of the function in the original, ECX or EDX is read before it is
   written (fall-through path, up to 24 instructions, ending at the next call or return);
2. the original callee, with the functions it calls directly (four levels), never writes that
   register;
3. the replacement writes it or makes a call.

`push ecx` that only makes room for a value stored to `[esp]` afterwards is not counted as a
read. Result on 11,206 table entries: 5 reported, among them both functions above and one hook
that was live (`CollisionProperty::attachList` 0x0125FF00, caller at 0x0125FF97 stores through
ECX after the call). They are parked with reason `register`.

## Limits

Only direct calls are examined, and only ECX and EDX. A caller reached through a branch after
the call is not followed.
