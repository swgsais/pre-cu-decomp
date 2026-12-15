# Naming STLport 4.5.3 runtime functions

The binary is SwgClient_r-0.0.119.798.exe (x86 PE, image base 0x400000,
built with Microsoft Visual C++ 6.0). It links STLport 4.5.3. Two kinds of
STLport code are in it:

- the library objects from `stlport_vc6_static.lib`;
- template instances the compiler emitted into the client for the types it
  used: `basic_string<char>` and `basic_string<unsigned short>` (the engine's
  `Unicode::String`), the iostreams, the locale facets (`num_put`, `num_get`,
  `ctype`, `collate`, `moneypunct`, `time_get` and others), `vector`,
  `_Rb_tree`, `hashtable`, `deque` and `list`.

Many library functions were already named by an exact byte match against the
library. The ones you get are the functions that did not match, mostly
template instances and code specific to this build.

The source is available. Read it to identify functions:

```
<lineage-src>/external/3rd/library/stlport453/src/
    *.cpp, *.c   (library objects: locale.cpp, locale_impl.cpp, ios.cpp,
                  iostream.cpp, fstream.cpp, sstream.cpp, strstream.cpp,
                  string_w.cpp, num_put.cpp, num_get.cpp, c_locale.c and so on)
<lineage-src>/external/3rd/library/stlport453/stlport/stl/
    _string.c, _string.h, _tree.c, _vector.c, _hashtable.c,
    _num_put.c, _num_get.c, _monetary.c, _time_facets.c, _istream.c,
    _ostream.c, _streambuf.c, _fstream.c, _sstream.c, _deque.c, _list.c,
    _algo.c, _algobase.h and others (template definitions)
```

## Input

A chunk file, `<decomp-vault>/work/stl/stl-NN.json`, holds `range` and
`sequence`. The sequence is every function in the address range, in address
order. Each entry has:

- `va`
- `size`
- `thunk`
- `name`: empty when unnamed. A `pc_...` name is a provisional role. Any other
  name is already established. Names with evidence `lib-signature` are exact
  byte matches, so trust them and use them as anchors.
- `evidence`
- `c`: the decompiled C file

To find callers and callees, use
`<decomp-vault>/raw-exports/call-graph.tsv` (columns: entry, callee VAs)
and grep for the 8-digit VA without `0x`. String literals are in
`<decomp-vault>/raw-exports/function-strings.tsv`. To disassemble:

```
llvm-objdump-19 -d --start-address=0x... --stop-address=0x... <decomp-vault>/inputs/SwgClient_r-0.0.119.798.exe
```

Template instances for one type are usually emitted next to each other and
next to their callers. Use the established neighbours, especially the
`lib-signature` ones, to work out which class and type a run belongs to.

## Output

Write `<decomp-vault>/work/stl/stl-NN.tsv` with these tab-separated
columns:

```
va	name	confidence	source_file	evidence
```

- Write one row for every unnamed or `pc_` entry in the chunk.
- `name`: write the qualified name without template arguments and without a
  parameter list, for example `_STL::basic_string::_M_reserve`,
  `_STL::_Rb_tree::insert_unique`, `_STL::num_put::do_put` or
  `_STL::locale::_M_throw_runtime_error`. Write constructors as
  `_STL::basic_ios::basic_ios`, destructors as
  `_STL::basic_ios::~basic_ios`, and MSVC deleting destructors as
  `Class::deleting_destructor`. Write operators without spaces
  (`_STL::basic_string::operator=`), except `operator new` and `operator
  delete`. If the code is not STLport (CRT, engine code, an EH funclet), say
  so in the evidence and give the name you can prove, or leave it empty.
- `confidence`: `strong` when the body proves it, `tentative` when the name
  rests on position or the body is generic, `unknown` when the name is
  empty.
- `source_file`: the STLport file that defines it (`_string.c`,
  `locale.cpp`), or empty.
- `evidence`: say how you identified it. Put the element type in the evidence
  when you know it, for example "instance for unsigned short (Unicode::String)".

Also check the established names inside your chunk that do not have
`lib-signature` evidence. If one is clearly wrong, add a row with the correct
name and evidence starting with `correction:`.

Do not modify anything else and do not run git. Keep helper scripts under
/tmp and delete them when done. Reply with counts (strong, tentative,
unknown, corrections) and the STLport classes and files the chunk covers.
