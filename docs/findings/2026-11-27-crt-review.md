# Statically linked C runtime: body review

Date: 2026-11-27

The client statically links the VC6 multithreaded C runtime (libcmt) and the
C++ support library (libcpmt). The CRT sits at 0x0131C000-0x01336900, just
before the gcc-built PCRE. That range holds 843 functions, and 784 of them were
unnamed or had only a provisional name. There is no VC6 `libcmt.lib` to use
for byte signatures (see `2026-11-27-library-signatures.md`).

So the CRT is named by body review instead. The range is split into 12
address-ordered chunks of 70 functions. Reviewers name each function from
its body, against the VC6 CRT sources: distinctive constants, FILE and
`_pctype` layouts, FP error op codes, call patterns, and the fact that the CRT
is linked in object-file order. The instructions are in the vault at
`work/crt/CRT_REVIEW_INSTRUCTIONS.md`, and `tools/python/crt_names.py`
merges the results.

Merge rules:

- Evidence is `crt-review:<crt source file>`, area `crt`, with no lineage line.
- A CRT name never replaces an export, library-signature or body-review name.
- Compiler funclets have no public symbol: SEH filters, `__except` blocks
  and `__finally` blocks. They get provisional `pc_crt_*` names.
- Undname's `` `scalar deleting destructor' `` becomes `deleting_destructor`.

## Chunks 00-02 (0x0131C030-0x01321B6A)

Of the 210 functions, 205 are named. Chunk 00 has 63 strong and 4 tentative,
chunk 01 has 48 strong and 19 tentative, and chunk 02 has 68 strong and 2
tentative. The 6 left unnamed are FP worker cores and dead epilogues. Two
earlier engine names were CRT bodies and were corrected:
`UIUnicode::icmp` is `_wcsicmp`, and `acos` is the `_CIacos` entry.

The chunks cover these CRT objects:

- `crt0.c` (`WinMainCRTStartup`), `onexit.c`, `exsup.asm` / `exsup3.asm`
- `trnsctrl.cpp`, `rtti.cpp`, `typinfo.cpp`, `stdexcpt.cpp`, `throw.cpp`,
  `ehvecctr.cpp` / `ehvecdtr.cpp`
- `malloc.c` / `free.c`
- the stdio objects (`fopen`, `fclose`, `fread`, `fwrite`, `fseek`, `ftell`,
  `fflush`, `fprintf`, `sscanf`, `vsprintf`)
- the time objects (`ctime`, `gmtime`, `mktime`, `localtim`, `asctime`)
- the FP objects (`pow`, `fmod`, `acos`, `floor`, `ceil`, `ftol`, `ieeemisc`)
- the string and ctype objects
- STLport's `c_locale_win32.c`

One Ghidra entry is off by the 8-byte `VC20XC00` signature that precedes
`_except_handler3`. It is recorded in `data/target/function_start_fixes.csv`,
together with two bogus mid-function entries found earlier.

## Chunks 03-06 (0x01321B78-0x01329CB0)

All 280 functions in these chunks are named. Chunk 03 has 68 strong, chunk 04
62, chunk 05 42 and chunk 06 68; the rest are tentative.

Two more engine names were CRT bodies and were corrected:
`NAMESPACE::TcpBlockAllocator::realloc` is `realloc`, and
`Base::CConfig::FindKey` is `__heap_select`. `crt_names.py` now adds a
corrected name to the rejected list, and the three corrections from chunks
00-02 were added as well.

The chunks cover these CRT objects:

- `realloc.c`, `setlocale.c`, `mlock.c` (`_lock` / `_unlock`), `tidtable.c`
- `crt0dat.c` (`_cinit`, `exit`, `_initterm`), `heapinit.c`, `stdargv.c`,
  `stdenvp.c`, `winxfltr.c` (`_XcptFilter`), `crt0msg.c`
- `cvt.c`, `output.c` (`_output` and its helpers), `_flsbuf.c`,
  `unhandld.cpp`, `fltin.c`
- the FP exception support (`fpexcept.c`, `fpctrl.c`, `87disp.asm`,
  `87cdisp.asm`)
- the P5 FDIV/FPREM workaround (`_adj_fdiv_*`, `_safe_fdiv`, `_adj_fprem*`).
  Its jump-table cases were decoded from the table at 0x018EEDBE and carry
  provisional `$` labels.
- `sbheap.c` (both the V6 and the old V5 small-block heap), `handler.cpp`,
  `_file.c`

Running total after seven chunks: 485 CRT functions named.

## Chunks 07-11: CRT block complete

Chunks 07 through 11 named 364 more functions. The CRT range
0x0131C000-0x01336900 now has 783 functions with `crt-review` names. Of the
784 that were unnamed or provisional, 7 are left unnamed: shared FP worker
cores with no public symbol, dead epilogues, and an `__except` block inside
`WinMainCRTStartup`.

The last chunks cover these objects:

- the rest of `undname.cpp`: `__unDName`, `UnDecorator::*`, `DName` and the
  node classes
- `calloc.c`, `woutput.c`, `read.c`, `lseek.c`, `commit.c`
- the locale initialisers (`inittime.c`, `initnum.c`, `initmon.c`,
  `initctyp.c`, `getqloc.c`)
- `ieee87.c`, `intrncvt.c`, `mbctype.c`, `strftime.c`, `xtoa.c`,
  `mantold.c`, `tenpow.c`, `input.c`, `tzset.c`, `winsig.c`, `getcwd.c`,
  `write.c`, `memcpy.asm`
- the remaining stdio buffering objects

Across all twelve chunks, five engine names turned out to sit on CRT bodies
and were corrected; each old name is rejected:

| Was | Is |
|---|---|
| `UIUnicode::icmp` | `_wcsicmp` |
| `acos` | `_CIacos` |
| `NAMESPACE::TcpBlockAllocator::realloc` | `realloc` |
| `Base::CConfig::FindKey` | `__heap_select` |
| `TemplateData::parseLine` | `UnDecorator::getECSUDataType` |

Four spelling rules were added along the way:

- Overloads keep one name, so `crt_names.py` drops the parameter lists
  reviewers wrote, for example `DName::operator+(char)`.
- A leading `$` is a real assembler symbol (`$I10_OUTPUT`) and is kept; a `$`
  inside a name marks a funclet label, which becomes a provisional name.
- Conversion operators to a named type keep their space
  (`UnDecorator::operator char*`). This is now in `docs/naming.md` and
  `symbols.has_bad_space`.
- `memcpy` and `memmove` have identical bodies in VC6. They were told apart
  by their callers: `_fwrite_lk` and `_fread_lk` call `memcpy` at
  0x0132C190, while `_shift` calls `memmove` at 0x0131D240.
