# Naming

## Preferred: original qualified names

When identity is established, use the original C++ qualified name exactly as
the engine spells it: `ClientObject::endBaselines`,
`SwgCuiCombatQueue::performActivate`. Sources of original names, strongest
first:

1. Export table (78 decorated names), confirmed.
2. RTTI class names (2,622) combined with vtable slot order and lineage
   declaration order.
3. Debug, profiler and `DEBUG_FATAL`-style strings that embed function or
   class names.
4. Lineage source with matching structure (calls, constants, strings).

Compiler-generated and idiom names:

- `Class::deleting_destructor`: the vtable destructor slot (MSVC scalar or
  vector deleting destructor), which calls `Class::~Class` and then frees.
- `Class::~Class` and `Class::Class`: the real destructor and constructor(s).
- `Class::vbase_destructor`: the MSVC virtual-base destructor (undname's
  `` `vbase dtor' ``), which runs `~Class` and then the virtual bases.
- Template instances drop `class`/`struct` keywords and spacing around
  punctuation: `Watcher<Object>::Watcher`. Spaces are allowed only inside
  template arguments (`unsigned int`).
- Operators are written without spaces (`Class::operator=`, `operator==`),
  except the allocation operators, which keep their one space:
  `Class::operator new`, `Class::operator delete` (and the `[]` forms), and
  conversion operators to a named type (`UnDecorator::operator char*`).

Overloads keep the same name. The registry may hold duplicate names on
different VAs. `symbols.py check` reports them for confirmation.

## Provisional names

When identity is only partly known:

```text
pc_<area>_<role>_<VA>
pc_ui_skills_build_profession_list_XXXXXXXX   (illustrative)
pc_net_dispatch_object_controller_XXXXXXXX    (illustrative)
```

- `area`: short subsystem tag (`ui`, `net`, `obj`, `gfx`, `anim`, `terrain`,
  `audio`, `file`, `crt`, `foundation`, ...).
- `role`: lowercase snake case, describing what the function does.
- `VA`: eight upper-case hex digits of the entry address. It must equal the
  row's VA (checked).

Never reuse a provisional name for a different role. When the original name
becomes known, replace the provisional name and keep the old one in the
evidence column (`was:pc_...`).

## Types

- Classes: RTTI name verbatim (`SwgCuiSkills2ProfessionGraph`).
- Members recovered from the binary and not from lineage: `m_<name>`, or
  `m_unk<offset hex>` until meaning is known.
- Vtable labels: `Class::vftable`, or `Class::vftable_at_<offset>` for
  secondary subobjects.
