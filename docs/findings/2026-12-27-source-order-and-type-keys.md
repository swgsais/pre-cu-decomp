# Source order of functions and variables, and type keys (2026-12-27)

Target: `SwgClient_r.exe` 0.0.119.798, SHA-256
`58012e57cebc499454812ba7ed96b1289db01e520963b4fc364edb41c322b2a8`.

## Functions keep their source order

Observed: inside one `.cpp` file, the order of the function addresses is the order of the
definitions in the source. `tools/python/hook_line_pairs.py` uses this. It takes the line of every
symbol from throwaway objects built with line information, takes the pairs that other evidence
gives as fixed points, and pairs what lies between two of them when the counts agree.

Test: known pairs were left out and paired again. 1,196 came out right and 4 wrong. The exceptions
are mostly `const` twins, which have identical bodies. The tool pairs about 1,160 functions that no
other rule could tell apart.

Two companions work on what is left. `hook_const_pairs.py` pairs `const` twins and overloads that
only one table slot can hold. `hook_body_pairs.py` compares argument slots, offsets, constants and
calls (test: 1,149 right, 4 wrong) and runs last.

## Variables keep it too, in three groups per file

Observed on neighbouring variables whose addresses other evidence gives:

| Kind of variable | Address with rising line | Neighbours that agree |
|---|---|---|
| plain type, non-zero constant initialiser | rises, initialised data | 126 of 126 |
| plain type, zero initialiser | rises, zero-filled data | 428 of 438 |
| no initialiser, or an object with a constructor | falls | 2,081 of 2,141 |

The variables of a group are packed: the next address is the last one plus or minus the size.
`tools/python/hook_data_order.py` places a variable when the placed neighbours bound it and exactly
one free address inside is used by the originals of all its users, or when the sizes lead to the same
address from both sides.

Test: a third of the known variables was hidden and placed again, three times. About 2,700 came out
right and 5 wrong; about a third of the hidden ones stayed unplaced. The stage places 809 more
variables.

The bind step had also dropped symbols that seemed to overlap. The overlap was padding: our compiler
starts a 12-byte container at a multiple of 16. The step now cuts padding, and it refuses a number at
an address that its size does not divide.

Together these brought the functions that are blocked by data of our own from 2,036 to 1,434.

## Messages are keyed by the address of a type name

`TransceiverBase::getGlobalReceiverInfo` (0x00AC3AC0) looks receivers up in a map keyed by the
pointer that `type_info::name()` returns. A rebuilt function passes the type descriptor of our own
module, so a receiver it connects is stored under another key, and a message that original code emits
never reaches it. Nothing crashes.

This is why `SwgCuiClusterSelection::performActivate` (0x00C7A180) alone left the test client on a
dark screen although its body matches. `tools/python/hook_type_map.py` matches the descriptors by the
name text they hold (2,686 of 2,890) and the bind step points our code at the original's. With that
the function passes: figure difference 5.0 and a normal picture.

## Later additions found through argument sizes

| Class | Original | Later source |
|---|---|---|
| `DynamicVariable` | type, value and position, 0x14 bytes; every read parses the value | adds a cached value, 0x20 bytes |
| `MessageQueueShipHit` | up vector, type, two integrity values | adds the hit location; the original client finds the point itself with `findPlayPoint_o` (0x00571360) |
| `AutoCommManager` | every trigger has a radius of 80 m (0x45C80000 = 6400 = 80 squared) | 100 m, or the extent radius for a ship with one hardpoint |
| `ShipComponentWeaponManager` | separate `bool` fields, no beam column | a flag word and a beam column |

The default and the `int` constructor of `DynamicVariable` leave the position unset. The default one
leaves the type unset as well.

## Not explained yet

- `CuiDataDrivenPage::SubscribedProperty` (0x00A7E570) and
  `HyperspaceManager::HyperspaceLocation` (0x011F2D20) are copy constructors in the original. Our
  compiler inlines them, so there is no symbol to pair.

## Text line spacing

`UITextStyle::SetProperty` (0x011016C0) stores the parsed line height as it is. The later source adds
one pixel for Japanese text. The test missed this at first: the rebuilt function compared property
names with our own copies, so it never took the branch. Binding more variables made it take effect,
and the text lines moved from 13 to 14 pixels apart. The picture check now measures the line spacing.
A function that passed before therefore has to be tested again when more of its variables are bound.

## Base number types

The type names in the original spell `AutoVariable<unsigned long>`, `AutoVariable<long>` and
`AutoDeltaVariable<signed char>`. So `uint32` is `unsigned long`, `int32` is `long` and `int8` is
`signed char`. With `unsigned int`, `int` and `char` the source compiled, but the posture, condition
and schematic variables used the generic callback template, and our own callbacks never ran.

## Later changes found by comparing calls

`tools/python/hook_shape_check.py` can read the call list of an unoptimised build of our source
(`build/odcalls.tsv`). A callee that this list reaches was only folded away by the compiler. The
functions that stayed were real differences:

| Function | Original | Later source |
|---|---|---|
| `CuiMediator::loadSizeLocation` (0x009C1D90) | keeps the saved rectangle inside the parent and lets the workspace place it | sets the rectangle as it is |
| `CuiTransfer::displayFrom`, `displayTo` (0x013AB650, 0x013AB710) | plain number | number with separators |
| `UISliderbase` clock callback (0x01171C00) | ignores the clock while the slider or a parent is hidden | tests enabled or visible |
| `Unicode::utf8ToWide` (0x011929D0) | converts through `UTF8ToUnicode` | own loop with checks for cut-off characters |
| `CreatureObject::setVisualPosture` (0x004328D0) | tells the player that they stand, kneel or lie down | no message |
| `ClientAsteroidFieldData` destructor (0x0058F770) | releases the hit effects only | also kills the asteroids |
| `UITableHeader::UpdateButtonLabels` (0x01189C00) | uses the column name as tooltip | asks for a separate tooltip |
| `GameObjectTypes::getTypeByName` (0x011B57D0) | walks the type table | uses a second map |

## Placing the remaining variables by elimination

`tools/python/hook_data_match.py` places a variable at the address that every one of its users
shares, after all other addresses in those functions are accounted for. With a third of the known
variables hidden, it placed about 70% of them again, with 1 to 3 wrong of about 850.

Some of our variables have no address at all. The original build turned file variables that nothing
writes, and `static const char *const` texts, into constants, across files as well. In our source
such variables should be `const`.

Comparing the starting value of each placed variable with the original's data section found about 12
later defaults, for example `GroundScene::ms_cameraFarPlane` (1024), `CuiChatManager::ms_chatStyleDefault`
(prose), `Bloom::ms_enable` (off) and `DetailAppearance::ms_crossFadeEnabled` (on).

## Array names look like pointer names

MSVC decorates `T x[7]` at file scope as `x@@3PAUT@@A`, the same as a pointer. The list that points
the rebuilt DLL's variables at the original read the size from the name, so 120 arrays were linked
for their first 4 bytes only. The rest of each array was our own copy, which nobody had filled in.
`CompressedQuaternionNamespace::FormatData::expandTenBit` (0x00AC0AD0) therefore returned the base
value without the offset, and the figure in the picture was shaded wrongly.

## Functions without a symbol of their own

About 1,500 rebuilt functions had nothing to pair with, for three reasons:

- A `static` function, or one in an unnamed namespace, has a symbol the linker does not see by name.
  `tools/python/lib_open_statics.py` changes the storage class of these symbols after each build.
- Our compiler expands small functions at every use. Where the original has a function of its own,
  the source now says `__declspec(noinline)`. Small math and graphics members that the original
  expands as well are kept in `recomp/harness/inline_instances.cpp` instead.
- The `sub ecx, N; jmp` pieces for a second base class are named by class and offset
  (`??_EX@@W7AEPAXI@Z`), which `gen_hooks.py` now reads.
- An unnamed-namespace function carries a hash of its file in the symbol, and the registry has its
  bare name. `tools/python/hook_unit_pairs.py` pairs the two through the object file that defines
  the symbol. This gave 128 pairs that name alone could not.
- Copy constructors, assignments and deleting destructors written by the compiler exist only where
  something calls them out of line. `recomp/harness/implicit_instances.cpp` asks for them, with
  `#pragma inline_depth(0)`. An explicit template instantiation can name a private nested class.

## Telling functions of one name apart

- Destructors of one name: take the deleting destructor in the class's vtable, which names the
  class, and follow its call. The vtable the destructor itself stores can be that of a base class.
- Overloads: the number of bytes removed at `ret`, then the list of calls of an unoptimised build.
- A catalogue row called a constructor that never uses `ecx` and ends in a plain `ret` is a free
  library helper that builds an object in place.
- Once a function gets a pair, the `ret` and member checks run on it for the first time. Most of
  the new failures in round 33 were wrong catalogue names, not wrong source.

## Finding original functions that were never catalogued (rounds 35 to 37)

A function can have source and still never go live, because nothing in the registry names its address.
These searches found several hundred of them:

- **Votes without a row.** `tools/python/` call matching gives address and symbol for callees of paired
  functions. A pair whose address has no registry row (kind `reverse` in `data/recomp/call_pairs.tsv`)
  is a function we already have.
- **Same slot of a matched vtable.** Compare our vtables, read from the object files, with
  `data/rtti/vtable_slots.csv`. When most slots of a class agree, an unnamed slot has our name. This
  named the deleting destructors of about 40 nested classes.
- **Between two matched neighbours.** Functions keep their source order, so an unnamed function between
  two named ones is usually the source function between them.
- **Pointers and jump thunks.** Functions reached only through a pointer or a `jmp` are missing from the
  function inventory. `tools/python/unlisted_functions.py` lists them.
- **Undefined externals.** Listing every C++ symbol our library uses but does not define shows missing
  source files and calls that only later versions make. `/FORCE:UNRESOLVED` hides them and leaves the
  address 0 behind.

A function of the original without any caller is kept by the linker, so a zero-caller function of ours
that has no gap in the original is a later addition.

## Class names as a check list

The type names in the data section (`.?AV...@@`) are the original's class list. Comparing them with the
names in our library, with file hashes removed, gave 2,541 equal of 2,683. The rest were standard library
classes and a short list of real differences: a `struct` that was a `class`, a helper class in a
namespace instead of nested, a message type under an older name, and later-era classes to remove. A
handler declared with a typedef where the original names a forward-declared class gives a different
message type, although the code is the same.

## Callers that rely on ECX or EDX

The original compiler saw that some small functions leave ECX and EDX alone, and their callers keep a
value there across the call. A rebuilt function may destroy both. `hook_reg_check.py` finds these
(13 so far). The loader now saves both registers around them (`g_keepRegisters` in
`recomp/hooks/hook_main.cpp`), so they can go live.

## Smaller lessons

- A loader table that is full must stop the program with a message. One that dropped entries silently
  caused crashes far from the cause.
- `dbghelp` writes a repeated unnamed namespace as `A0x<hash>::`, not as `anonymous namespace`.
- Replacing one function of the C runtime whose object file is still needed for others gives LNK2005.
  `/FORCE:MULTIPLE` accepts it; check that only the intended names are listed.
- When an accepted list crashes with a new build, look first at newly paired helpers with a wrong name.
- "The same value either way" was wrong twice as a reason to keep a difference.
- Several reads from a stream as arguments of one call depend on the compiler's evaluation order. Read
  into variables first.
- An allocation size in the original against our class size finds later-era members. Equal sizes do not
  prove equal layouts, because a member can live in another class of the hierarchy.

## Start-up order places variables with a constructor (round 36)

The original's table of static initialisers (`.CRT$XCU`, copied to 0x0184D004, 26,339 entries) is in
link order, and inside one source file it is in the order of the declarations. Our objects have the
same table as relocations. The method:

1. Read for every entry of the original the object that its initialiser constructs.
2. Read for every object file the list of initialisers and the variable that each one belongs to.
3. Use the variables that are already placed as fixed points, and align the entries between two of them.
4. Compare the texts that both initialisers use, so that a missing or extra variable does not shift
   the rest.
5. Accept a placement only when a paired function uses the address where ours uses the variable.

With known variables hidden, 495 of 497 placements were right.

- **A list of similar loaders can be shifted by one.** Texts do not help when the objects have none, and
  each step of the shift agrees with its neighbours. The class name in the vtable that the initialiser
  sets settles it. It moved 60 UI loader objects by one entry, 16 of which had been bound wrongly
  through call sites.
- The table also shows the true order of declarations. It differs from later source in several files.

## Forcing a function to exist in the library (round 36)

- An implicit copy constructor, assignment or destructor stays a real function when it is declared
  `__declspec(noinline) T(T const &) = default;`.
- A private or protected inline member can be taken from outside the class through an explicit
  instantiation: `template struct Keep<type, &Class::member>;` ignores access rules.
- An explicit instantiation with a nested class that is still incomplete gives member pointers of
  16 bytes. Instantiate after the full definition.
- MSVC 7.1 does not fold equal file-local functions, so each file has its own copy to pair.

## Variables of a statically linked library (round 36)

A header that defaults to `__declspec(dllimport)` makes the rebuilt code read through an import slot
that the original does not have. Define the library's static switch (`PCRE_STATIC`,
`GENSOCK_STATIC_LINK`) and bind the plain variable to its address in the original.

## Placing the last variables (round 37)

- **Line up the order of references.** In a paired function, the variables used by our code and by the
  original appear in the same order when the bodies agree. Over 8,142 placed variables this confirmed
  nearly all, found about 15 wrong ones and placed about 100 new ones.
- **Function statics stack downward.** MSVC 7.1 puts the statics of one function directly below their
  guard word, in declaration order. 772 of 787 known statics follow this rule exactly.
- **Unnamed-namespace vtables** can be matched through the type descriptor, because the original's
  type name contains the source file name (`tools/python/hook_vtable_anon.py`, 56 of 56).
- **A variable that has no place in the original is often a later addition.** Most of the remaining
  blockers were features that the 2003 client does not have; removing them freed the functions.
- **Watch short spellings in name rules.** The type map changed `_S` (wide character) to `G` and also
  damaged the namespace `_STL`. 92 types with wide text had no match, so receivers of those messages
  were not found by the message dispatcher.

## Round 38: corrections found by the checks

- `0x00941780` and `0x00941940` were registered as `OwnedTransceiver` constructors. Both take three arguments, allocate the transceiver and append it to a list: they are `Callback::connect`. The return check (`ret 0xC` against `ret 8`) shows this without reading the body.
- `0x006C8000` is the copy constructor of `VertexBufferBaseIterator`, `0x0119B920` is `MessageQueueCombatDamage::getDefender` (returns the id by value), and `0x008317E0` is a tree search, not `getTrackId`.
- `0x00ADC850` and `0x00ADC8F0` (NebulaLightningData get and put) receive the data object in `ecx` and the stream on the stack. A C++ function with the source signature cannot replace them directly.
- `PointerDeleter::operator()` is inlined nearly everywhere in the original. Only two instantiations exist as functions, so it must not be kept out of line in general.
- `NetworkIdArchive` defines the unsigned 64-bit get and put first and the signed pair second. All four bodies are equal in pairs, so the order is inferred, not observed.
