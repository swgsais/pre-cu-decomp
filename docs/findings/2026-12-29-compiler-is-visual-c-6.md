# The target was compiled with Visual C++ 6.0, and that decides which STLport helpers exist

2026-12-29, SwgClient_r 0.0.119.798 (SHA-256 `58012e57...`).

## Observed

The "Rich" record in the DOS header lists the tools that made the objects:

| tool stamp | build | objects | tool |
|---|---|---|---|
| `0x0031` | 9044 | 1,839 | Visual C++ 6.0 SP5 with the Processor Pack, C++ |
| `0x0030` | 9044 | 37 | the same, C |
| `0x000B` / `0x000A` | 8047 | 14 / 178 | Visual C++ 6.0, C++ / C (outside libraries) |
| `0x0004` | 8447 | 49 | linker 6.0 |
| `0x005D`, `0x005F` | 3077 | 3 | Visual C++ 7.1 tools (import libraries of a later SDK) |

The header field for the linker says 6.0 as well. The count of 1,839 fits the 1,829 units in `recomp/units.cmake`.
Earlier notes said "MSVC 7.1"; that was wrong and is corrected. The rules found under that name (source order of
functions and variables, one bit per function static, evaluation order of arguments) were measured on the target, so
they stay valid.

## What follows for STLport

STLport 4.5.3 chooses its code by compiler version (`config/stl_msvc.h`). For Visual C++ 6 it switches on, among others:

- `_STLP_DEFAULT_CONSTRUCTOR_BUG`: `map::operator[]` makes its default value through `__default_constructed` and
  `__default_constructed_aux`.
- `_STLP_NO_MEMBER_TEMPLATE_CLASSES` together with `_STLP_NO_CLASS_PARTIAL_SPECIALIZATION`: a container passes its own
  allocator type on to its nodes. A tree node allocator is `allocator<value>` instead of `allocator<node>`, the bucket
  vector of a hash table is `vector<void*, allocator<value>>`, so every hash table has its own copy of the vector
  functions, and `_STLP_alloc_proxy` gets `allocate` and `deallocate` members of its own.
- `_STLP_USE_OLD_HP_ITERATOR_QUERIES`: `iterator_category`, `value_type` and `distance_type` are functions.
- `_STLP_MSVC50_COMPATIBILITY`: reverse iterators have the long parameter list.

Our configuration for the current compiler had none of these, so our library lacked functions that the target has, and
several copies in the target had a single one in ours. The switches are set now in `config/stl_msvc_modern.h`.

The library signatures agree: functions of the STLport library itself match `stlport_vc6_static.lib`.

## Effect on the rebuild

All 1,829 units compile with these switches. One place needed a change: `UIManager` keeps a hash table with wide strings
as key. In Visual C++ 6 `wchar_t` is `unsigned short`, so STLport's `hash<wstring>` also served the 16-bit strings of the
game. Our 16-bit character is `char16_t`, so `stl/_string_hash.h` has one more specialization.

1,057 matched functions got a new spelling, nearly all of them members of `_STLP_alloc_proxy`. The registry names follow the
new spelling. Eight matches lost their partner and are open again; `vector<void*>::reserve` at `00AC7430` is one of them,
because it belongs to one hash table and not to all.
