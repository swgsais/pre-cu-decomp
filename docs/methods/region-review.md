# Naming unnamed engine functions by address region

The binary is SwgClient_r-0.0.119.798.exe, the 2005 Star Wars Galaxies
client: x86 PE, image base 0x400000, built with MSVC 6 and STLport 4.5.3. Most
of its functions already have names in the registry. You get one
address-ordered region whose functions are still unnamed or carry only a
provisional role name (`pc_...`). Name them from the engine source.

## Sources

| What | Where |
|---|---|
| Main lineage tree (later C++ source of the same engine) | `<lineage-src>` |
| Pristine upstream copy, before the fork's 2026 changes | `<lineage-upstream-src>` |

A definition that exists only in the fork, and not upstream, cannot be in
this 2005 binary.

Searching works best with:

- `grep -rn "<string literal>" <src>` for a string literal the function uses.
  Assert, warning and debug strings often contain the function's own name.
- grep for the names of its already-named callees and callers.

## Input

`<decomp-vault>/work/region/region-NN.json` holds `range` and
`sequence`. The sequence lists every function in the range, in address
order. Each entry has:

- `va`, `size`
- `name`: empty when unnamed; a provisional role when `pc_...`; otherwise
  established
- `lineage`: file:line of an established name
- `evidence`
- `c`: the decompiled C file. Callee names inside it are mostly right, but not
  always.

The sequence is not every function in the range. It holds the targets and
three neighbours on each side. Where functions were left out, the entry after
the gap carries `omitted_before: N`: N functions that already have names
sit there and are not shown. Never count positions across such a gap.
Disassemble the range, or look up the omitted functions in the registry
(`<repo>/symbols/functions.csv`), before you name
a target by its position.

Link order keeps the functions of one source file together. Named
neighbours with a `lineage` tell you which `.cpp` file a run of unnamed
functions most likely comes from. Read that file and match the definitions in
source order. Expect gaps: inlined functions, folded identical code, and
2005-only code.

Callers and callees are in `<decomp-vault>/raw-exports/call-graph.tsv`
(columns: entry, callee VAs). Grep for the 8-digit VA without `0x`. String
literals are in `<decomp-vault>/raw-exports/function-strings.tsv`. To
disassemble:

```
llvm-objdump-19 -d --start-address=0x... --stop-address=0x... <decomp-vault>/inputs/SwgClient_r-0.0.119.798.exe
```

## Output

`<decomp-vault>/work/region/region-NN.tsv`, tab-separated, with exactly
these columns:

```
va	verdict	name	file	line	evidence
```

- One row for every unnamed or `pc_` entry.
- `verdict` is one of:
  - `match-strong`: the body proves it.
  - `match-weak`: it rests mostly on position or a generic body.
  - `no-source-counterpart`: real code with no definition, such as STL or
    compiler helpers, or 2005-only code. Leave `name` empty unless you can
    prove an STLport or CRT name.
  - `unknown`.
- `name`: the qualified C++ name.
  - Operators are written without spaces (`Class::operator=`), except
    `operator new` and `operator delete`.
  - File-statics inside `namespace XNamespace {}` are `XNamespace::name`.
  - Nested classes keep their nesting.
  - Do not write parameter lists.
  - Do write the template arguments of a class template instance, as in
    `CuiMediatorFactory::Constructor<SwgCuiLocations>::create` or
    `MessageDispatch::Transceiver<bool,Messages::Aborted>::~Transceiver`, so
    that instances stay distinct. Write no space after a comma.
    `tools/python/template_args.py` also adds arguments recorded in the
    evidence.
- `file`: the source path relative to the src root of the main tree. Use the
  upstream tree's path only when the definition exists only there.
- `line`: the line that holds the definition's name, or empty.
- `evidence`: a short justification. For runs of near-identical small
  functions, name the distinguishing constant, field offset, vtable slot or
  caller.

If an established name in the region is clearly wrong, add a row for it with
verdict `correction` and the right name, file and line. If an entry is not a
separate function (code split off from the function before it), use verdict
`unknown` and write "not a separate function" in the evidence.

Do not modify anything else and do not run git. Keep helper scripts under
/tmp and delete them when done. Reply with the verdict counts, the source
files covered and any systematic problems.
