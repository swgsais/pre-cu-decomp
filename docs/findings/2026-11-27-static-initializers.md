# 2026-11-27: 65,018 functions the analysis never created

## Finding

The function table was incomplete. A default Ghidra analysis creates
functions from calls, vtables and exports. VC6 dynamic initializers are
reached only through a pointer table at the start of `.data`
(`0x0184D000`, `__xc_a`), which `_initterm` walks at startup, so none of them
became functions.

The table holds **26,345** entries in address order. Each entry is a stub:

| Stub form | Count | Meaning |
|---|---|---|
| `call init ; jmp atexit` | 24,725 | object with a destructor |
| `jmp init` | 1,609 | object without a destructor |
| other | 11 | initializer body placed directly at the entry |

For the first form the compiler also emits `init` (construct or compute the
object), `atexit` (`push dtor ; call _atexit ; pop ecx ; ret`) and `dtor`.

`tools/ghidra/CreateStaticInitFunctions.java` types the table, disassembles
every stub and creates the stub and the helpers its instruction pattern
proves. It created **65,018** functions; the other helpers already existed as
anonymous functions.

## Effect on the numbers

| | Before | After |
|---|---|---|
| Functions in `data/target/functions.csv` | 96,873 | 161,891 |
| Non-trivial functions | 91,795 | 155,199 |
| Share of `.text` covered by functions | 86.0% | to be remeasured |

The earlier "named" percentages were against the smaller table. Against the
complete table:

| Non-trivial functions | Count | Share |
|---|---|---|
| Original qualified name | 18,516 | 11.9% |
| Provisional role name (`pc_…`) | 100,514 | 64.8% |
| Unnamed | 36,169 | 23.3% |

`symbols.py status` now reports the first two rows separately
(`originalNamePctOfNonTrivial`, `provisionalNamePctOfNonTrivial`). The single
`namedPctOfNonTrivial` figure mixes them and should not be quoted alone.

## Naming

`tools/python/static_init_names.py` gives each of these functions a
provisional name with its role:

```text
pc_<area>_static_init_<VA>        table entry
pc_<area>_static_init_body_<VA>   constructs or computes the object
pc_<area>_static_atexit_<VA>      registers the destructor
pc_<area>_static_dtor_<VA>        destroys the object
```

102,117 rows: evidence `crt-init-table;index=N`, `confirmed` for stubs,
`strong` for helpers. A helper with more than one caller is not renamed.
`<area>` is the lineage library of the nearest named functions on both sides
when they agree; 47,068 rows are still `unk`.

These names say what a function is for, not which object it serves. The next
step is to attach each one to its global (the address loaded into `ECX`, or
the store target) and to the lineage definition of that global.

## Consequences for other passes

- `layout_names.py` and `callgraph_names.py` skip these functions: they have
  no lineage definition and are not part of the source-order sequence.
- A previous unnamed "function" count of about 71,000 included roughly
  37,000 of these helpers.
- The initializer table is in link order, so it is an independent witness of
  translation-unit order and boundaries. Not yet used.

## What the static objects are

The atexit stub of each initializer pushes a thunk `mov ecx, <object> ; jmp
<destructor>`, so the destructor identifies the object's class. 24,320
objects have such a thunk (vault: `raw-exports/static-objects.tsv`), with
only 717 distinct destructors:

| Destructor | Objects | Class |
|---|---|---|
| `0x00429EA0` | 12,973 | `StringId` (two `basic_string<char>` members; constructed by `0x0118B910` from table and text strings) |
| `0x00401630` | 10,152 | `basic_string<char>` |
| `0x00423B20` | 217 | `basic_string<unsigned short>` |
| 714 others | 978 | `ConstCharCrcLowerString`, `ConstCharCrcString`, `TemporaryCrcString`, STL containers, engine classes |

`StringId::StringId` and `StringId::~StringId` are added to the registry on
this evidence.

`tools/python/static_init_strings.py` reads the string literals each
initializer body refers to straight from the binary (the functions were
created without auto-analysis, so Ghidra holds no references for them):
24,311 of 26,339 initializers carry strings, for example
`StringId("ui_mission", "wait_details")`.

## Why there are so many

12,973 `StringId` constants is far more than the lineage tree defines once.
They are constants defined in headers (`const StringId x("table", "text")`
has internal linkage), so every translation unit that includes the header
gets its own copy and its own initializer. The run of initializers a
translation unit contributes is therefore a fingerprint of the headers it
includes, in include order.

Feeding the initializer strings to `tu_witness.py` raises witnessed functions
from 5,260 to 7,070 but places no additional file: the strings are shared
through headers. Matching each translation unit's initializer run against the
header-include closure of each lineage `.cpp` is the way to place the
remaining files, and is the next step.

## Coverage of `.text`

Functions now cover 89.8% of the code section (86.0% before). 34,874
uncovered runs still contain non-padding bytes (598,735 bytes in total;
32,870 of the runs are shorter than 16 bytes). The largest are in
`0x0131A000`–`0x01397000`, the runtime-library region. List in the vault:
`raw-exports/uncovered-code-runs.tsv`. Not yet triaged into code and inline
data.

## Triage of the uncovered runs

`tools/ghidra/TriageUncoveredRuns.java` classified the 34,371 runs that
remained outside every function:

| Kind | Runs | Meaning |
|---|---|---|
| `__ehhandler` stub | 31,247 | `mov eax, OFFSET FuncInfo ; jmp __CxxFrameHandler`; compiler-generated, pushed by the owning function's prologue. Counted separately by this project's rules, not functions. |
| Instructions, referenced | 738 | Code reached only through a data pointer or an out-of-function jump (callbacks, table entries). **Created as functions.** |
| Instructions, unreferenced | about 950 | Orphan code, 17.7 KB in total. Reported only. |
| Defined data | 256 | Jump tables and constants inside `.text`. |
| Undefined bytes | 1,175 | 180 KB, mostly large blocks in `0x012E8000`–`0x01397000` (runtime-library region). Not yet identified as code or data. |

The function table is now 162,629 functions (155,807 non-trivial). The 738
new functions closed layout gaps: rerunning the passes added 268 original
names and 296 code-group roles.

## Unreferenced code: 2,272 more functions

The undefined blocks in the runtime-library region are real code that nothing
calls or points to: unused library functions the linker kept, and import
thunks. `tools/ghidra/CreateOrphanFunctions.java` walks each unreferenced run
of 16 bytes or more and creates a function wherever code that follows padding
decodes cleanly to a return or jump: 2,272 functions (138,774 bytes; 1,896
end in a return, 376 in a jump). 1,720 candidate starts were rejected (data,
or code that does not reach an exit).

Function table: **164,902 functions, 157,209 non-trivial**. Closing those gaps
let the layout passes add 418 original names.

## Committed table of static objects

`data/target/static_objects.csv` (`tools/python/static_objects.py`) lists the
24,320 global objects that register a destructor: position in the
initializer table, stub, object address, destructor, class and the string
literals the initializer uses. 23,041 rows carry strings.

| Class | Objects |
|---|---|
| `StringId` | 12,973 |
| `_STL::basic_string<char>` | 10,166 |
| `MessageDispatch::Transceiver<…>` (by reviewed destructor role) | 245 |
| `_STL::basic_string<unsigned short>` | 217 |
| STL containers and engine classes (33 destructor identities) | 393 |
| unidentified destructor | 326 |

This is the first typed inventory of the client's global data: each row is a
named-by-content global (for example the `StringId` whose text is
`profanity_filter_off` at `0x0192FBBC`). Objects without a destructor
(plain constants computed at startup, 1,609 `jmp`-form stubs) are not in the
table yet. `StringId` table names shorter than three characters (such as
`ui`) are dropped by the string extractor's minimum length.

## Small stubs: 223 more functions

Body review reported one- and two-instruction functions missing from the
table (bare `ret` stubs, single-load accessors). `tools/python/code_coverage.py`
now produces the list of uncovered runs, and `CreateOrphanFunctions.java` was
rerun with no minimum length: 223 functions created (212 end in a return, 176
are eight bytes or less). Function table: 165,126 functions, 157,254
non-trivial; `.text` coverage 90.7% before this step.

What remains outside every function: 31,247 `__ehhandler` stubs, about 250
jump tables and constants, and roughly 1,250 unreferenced instruction runs
that do not decode to a clean exit (most likely switch-case blocks whose jump
table Ghidra did not resolve, so they belong to existing functions).
