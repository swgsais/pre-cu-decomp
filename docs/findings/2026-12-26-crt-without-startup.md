# The hook DLL's C runtime is never started

Date: 2026-12-26. Target: SwgClient_r 0.0.119.798 (SHA-256 in `config/target.lock.json`).

## Observation

Group testing parked five hooks that break the login: `StdioFile::close`, `Thread::start`,
`UdpManager::EstablishConnection`, `Unicode::toLowerWide` and `Unicode::toUpperWide`. Three of
them call `fclose`, `_beginthreadex` and `rand`.

The hook DLL links the static C runtime but is linked with `/ENTRY:DllMain`, so the runtime's
start-up code never runs: no heap handle, no per-thread data, no stream table.

A stand-alone probe DLL built the same way (static runtime, `/ENTRY:DllMain`, same compiler and
SDK), loaded by a small program, shows which calls survive that:

| Works | Crashes or returns null |
|---|---|
| `_snprintf`, `sprintf`, `_snwprintf`, `sscanf` | `malloc`, `calloc`, `realloc`, `_strdup`, CRT `operator new` |
| `atoi`, `atol`, `strtol`, `strtoul`, `atof`, `strtod`, `_itoa`, `_gcvt` | `rand`, `srand`, `strtok` |
| `errno`, `time`, `_get_timezone` | `fopen` and every stream function, `puts`, `fprintf` |
| `toupper`, `isalpha`, `towupper`, `towlower`, `iswdigit`, `iswprint` | `gmtime`, `localtime` (null), `ctime`, `mktime` |
| string, memory, math, `qsort`, `bsearch`, `mbstowcs` | `_fullpath`, `_findfirst`, `getenv`, `atexit` |
| `dynamic_cast`, a function-local static without destructor | `_beginthreadex`, `typeid(x).name()`, `throw` |

## Change

1. `hook_main.cpp` now starts the runtime by hand before it installs hooks: `__vcrt_initialize()`,
   `__acrt_initialize()` and the C initialiser table (`_initterm_e(__xi_a, __xi_z)`). These are
   the calls the normal DLL start-up makes before it runs the C++ static initialisers, which
   still never run. The probe DLL with the same three calls passes every row of the table
   except `getenv` (no environment copy) and `atexit`. `SWGRECOMP_NOCRT=1` turns it off.
   This also matters for exceptions: without it the runtime's C++ frame handler ended the
   process on the first exception that passed a rebuilt frame, which hid the real fault.
2. The two runtimes still have separate heaps, stream tables and random state.
   `data/recomp/crt_bind.tsv` lists 23 runtime functions whose arguments and result have the
   same form in the original's runtime (MSVC 6.0) and ours: the heap functions, `rand`, `srand`,
   the stream functions, `_fullpath`, `_beginthreadex`, `_endthreadex`, `getenv`, `atexit`.
   `hook_rev_list.py` adds each one that is present in the DLL to the reverse list, with the
   address of the original's function from the registry (area `crt`). The DLL's copy then starts
   with a jump to the original, so memory and streams belong to one runtime.
3. `data/recomp/crt_unsafe.txt` lists the functions that stay unsafe when they are not bound
   (`_strdup`, `fopen_s`, `fprintf` on a stream, `_write`, and the bound ones in case they are
   missing from the reverse list). `hook_trap_check.py` reports a hook that can reach one of
   them (rows `crt:<name>`), the same way as a hook that reaches a trap stub. The walk does not
   enter the DLL's own runtime functions.

`hook_safety.py` did not see any of this: a C runtime function is an undefined function symbol
of the rebuilt library, not library data.

## Result

Static count before the change: 133 live hooks could reach a failing runtime call, most of them
only on an error path, which is why the login gate passed with them live. `rand` was checked
against the registry by its constants (0x343FD, 0x269EC3 at 0x0131E4DA).

Login gate with the runtime started and the 21 bound functions present in the DLL: passed
(5,422 allowed, figure difference 1.4).
