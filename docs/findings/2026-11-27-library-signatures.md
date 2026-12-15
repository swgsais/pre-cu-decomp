# Library signatures: naming linked third-party code from its static libraries

Date: 2026-11-27

## Why

After twenty-eight body-review rounds, 15,171 non-trivial functions had no
name. They were not spread evenly. A third sat in 0x012E0000-0x0139FFFF,
which has no lineage C++ definitions. Its string literals identify the code
as the STLport runtime (locale, iostreams), PCRE, libxml2 and zlib. The
source-based passes cannot reach this code: the libraries are C, or are
linked as prebuilt objects.

The lineage tree ships the static libraries themselves, under
`external/3rd/library/*/lib`. Where the client was linked against the same
build, the exe contains the library's object code unchanged, apart from the
4-byte fields the linker patches.

## Method

`tools/python/lib_signatures.py` reads each archive's i386 COFF objects. For
every function symbol in a code section it builds a signature: the bytes, with
every relocated field masked (DIR32, DIR32NB, REL32, SECREL). It then tests
each signature at every exe function start. The rules:

- A match needs every unmasked byte equal, at least 12 bytes, and at least 10
  unmasked bytes.
- Ambiguous matches are dropped. That covers one signature matching several
  starts, and several names matching one start (identical code under several
  names).
- **Region rule.** A library is linked as one block. Its region is the span of
  its long, unambiguous matches (64 or more unmasked bytes), plus 8 KB on each
  side. Shorter matches are accepted only inside that region. The rule
  rejects small library functions that happen to be identical to client code
  elsewhere: before it was added, a 24-byte `Config::~Config` from
  CommodityAPI matched a client destructor at 0x00A989A0.
- **Callees.** A matched function's REL32 relocations to function symbols name
  their targets as well, again only inside the region. This picks up
  file-static helpers that are too short to match on their own bytes.
- **Spelling.** Names are demangled with llvm-undname (one batch run) and
  normalised to `docs/naming.md`: no `class` or `struct` keywords, no space
  after a template comma, constructors and destructors without repeated
  template arguments. The deleting and virtual-base destructors become
  `deleting_destructor` and `vbase_destructor`.
- **Precedence.** Original names are kept, and agreement with them is
  reported. A confirmed match (64 or more unmasked bytes) may replace a
  heuristic name, but never a body-review, export or manual name.

## Result

| Library | Region | Names |
|---|---|---|
| libxml2 2.6.7 (`libxml2-win32-release.lib`) | 0x01341100-0x01396900 | 1,394 |
| STLport 4.5.3 (`stlport_vc6_static.lib`) | 0x012E5280-0x0131F1A0 | 668 |
| CommodityAPI (soePlatform) | 0x012C0810-0x012CB580 | 69 |
| zlib (`zlib.lib`) | 0x01392BC0-0x0139C430 | 64 |
| PCRE 4.1 (`libpcre.a`, a gcc build) | 0x01336908-0x01340310 | 17 |
| Total | | 2,212 |

**Checks:**

- **Existing names.** Thirteen original names already in the registry agree
  with the library match. One differs: 0x01309F20, a 174-byte exact match for
  `_STL::ios_base::register_callback`, previously had the heuristic name
  `_Stl_expand_array`. It was corrected.
- **Error strings.** libxml2 error strings name the function that raises them.
  Every one that names its own function (52) agrees with the match. The
  other six strings name a different function in the libxml2 source as well,
  for example `xmlParseStartTag2` printing `xmlParseStartTag:`.

**Libraries that matched nothing (later or different builds):**

- libjpeg
- d3dx9
- unicows
- NvTriStrip
- ATI DXTC
- the stationapi libraries
- the other soePlatform libraries. Their 2–7 short matches fell outside any
  region and were dropped.

PCRE was linked from the gcc-built `pcre/4.1/win32/lib/libpcre.a`: its code
is byte-identical in the exe (unaligned gcc function starts such as
0x01338908). The C runtime (the VC6 `libcmt.lib`) is not in the lineage tree;
it is the largest remaining unnamed block, and a VC6 `libcmt.lib` would let
the same tool name it.

### Library functions Ghidra had not created

A signature with no match at a function start is also searched for at every
byte of its library's region. 33 long signatures occur exactly once there,
at addresses where auto-analysis created no function (it merged them into
the preceding function, or never reached them): `pcre_compile`,
`pcre_fullinfo`, libxml2 catalog and dump functions, two CommodityAPI XOR
routines. They are listed in `data/target/lib_signature_starts.csv`;
`tools/ghidra/CreateLibraryFunctions.java` creates them, splitting the
containing function and restoring its name, and names them.

## Reproduce

```sh
L=<lineage>/src/external/3rd/library
python tools/python/lib_signatures.py <exe> <function-inventory.tsv> \
  $L/libxml2-2.6.7.win32/lib/libxml2-win32-release.lib \
  $L/stlport453/lib/win32/stlport_vc6_static.lib \
  $L/zlib/lib/win32/zlib.lib \
  $L/soePlatform/libs/Win32-Release/CommodityAPI.lib \
  $L/soePlatform/libs/Win32-Release/Base.lib \
  $L/soePlatform/libs/Win32-Release/ChatAPI.lib \
  $L/soePlatform/libs/Win32-Release/Network.lib \
  $L/stationapi/rdp.lib --apply
```

Run on the project database: 29 created, 4 split out of a containing function
(whose name was restored), 0 failed. After the export refresh the matcher
named 34 of them (26 libxml2, 6 PCRE, 2 CommodityAPI); Ghidra now has 315,418
functions, 157,409 non-trivial.
