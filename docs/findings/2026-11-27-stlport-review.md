# STLport runtime and template instances: body review

Date: 2026-11-27

The block at 0x012E0000-0x0131C000 holds 1,398 functions, 665 of them
unnamed or provisional. It has STLport library objects that the byte
signatures did not match. It also has template instances the compiler
emitted for the engine's own types (`basic_string` for `Unicode::String`,
`vector`, `_Rb_tree`, `sort` helpers), together with the engine code that
uses them. The engine code here is sharedPathfinding.

The block is reviewed in 10 address-ordered chunks against the STLport 4.5.3
source in the lineage tree. Instructions are in the vault at
`work/stl/STL_REVIEW_INSTRUCTIONS.md`. Results are merged with
`crt_names.py --kind=stl`, which writes evidence `stl-review:<file>` and
area `stl`.

One reviewer extracted `dll_main.obj` and `locale_impl.obj` from
`stlport_vc6_static.lib`. In those objects, the order of the per-function
COMDAT sections is exactly the order in the binary. Functions with
`lib-signature` names therefore anchor every unnamed function to a slot,
and the slot size has to match. Identical-body pairs such as const and
non-const `begin`/`end`/`operator[]`/`at` are told apart only by that slot
order, so they are marked `tentative`.

## Chunks 00, 02, 03

The three chunks named 192 functions.

- One wrong name was corrected:
  `ShaderPrimitiveSetTemplate::LocalShaderPrimitiveTemplate::install` is
  `ConfigSharedPathfinding::install`. Its body reads the SharedPathfinding
  ConfigFile keys.
- Three provisional names were wrong: three `pc_stl_throw_length_error`
  rows are `__stl_throw_range_error`, `__stl_throw_invalid_argument` and
  `__stl_throw_overflow_error`.
- 18 Ghidra entries are not functions. They are unreachable epilogues after
  `_CxxThrowException`, and code after a try/catch that Ghidra split off. They
  stay unnamed and are listed in `data/target/function_start_fixes.csv`.

## Chunks 01, 04, 06, 07

These four chunks named 350 functions.

- **Chunk 01** is mostly sharedPathfinding, SharedRegex and Xml engine code,
  together with its `vector`, `_Rb_tree`, heap and `basic_string<unsigned
  short>` instances.
- **Chunk 04** is `locale_impl.cpp`: locale construction and the
  `num_get`/`num_put`/`money_*`/`time_*` facet destructors. The eight
  `num_get::do_get` and two `num_put::do_put` overloads per character type
  were checked against the facet vftables (0x016010E4, 0x016010BC,
  0x01600FA8, 0x01600F80). Their slot order equals the COMDAT order and the
  binary order.
- **Chunk 06** covers `fstream`, `streambuf`, `ctype`, `messages`, `collate`
  and `codecvt`.
- **Chunk 07** covers `numpunct` and `monetary`, including the static-string
  initializers, named by their object symbols (`_$E34` and so on).

One name was corrected: `locale::_M_throw_runtime_error` was missing its
`_STL::` prefix.

`lib_signatures.py` truncated `operator()` to `operator`, because it stripped
the parameter list at the first `(`. The bug is fixed and two names were
repaired (`_STL::locale::operator()`).

## Chunks 05, 08, 09: block complete

These chunks named 174 more functions. The block 0x012E0000-0x0131C000 now
has 646 `stl-review` names. Of the 665 functions that were unnamed or
provisional, 19 are left unnamed. Those 19 are pieces of other functions; they
are listed in `data/target/function_start_fixes.csv`.

- **Chunk 05** has the `num_get` integer helpers, `ios_base`, `basic_ios`,
  `basic_filebuf` and the `basic_*fstream` constructors. The
  `(const char*, openmode)` and `(int fd, openmode)` constructors are told
  apart by which `_Filebuf_base::_M_open` they call. A dead tail at
  0x0130A0B2 was merged with `_STL::ios_base::failure::failure`, whose entry
  moves to 0x0130A0C0.
- **Chunk 08** has `moneypunct<unsigned short,false>`, `money_get`,
  `money_put`, `time_get`, `time_put`, `num_get` and `num_put<char>`. Every
  facet overload was checked against its RTTI-identified vftable.
- **Chunk 09** has the `num_put<unsigned short>` tail, `__string_to_float`
  and STLport's Win32 C locale layer.

In MSVC 6, overloaded virtuals take vftable slots in reverse declaration
order. Each overload's slot, `ret` size and COMDAT position agree with that
rule.

Small facet functions were never created as functions in Ghidra, because
identical code was folded or the functions are unreferenced:

- `ostreambuf_iterator::operator*` and `operator++()` at 0x013191A0,
  0x013191B0, 0x013193A0 and 0x013193B0
- `do_frac_digits`
- several `sync` / `showmanyc` / `do_always_noconv` stubs
