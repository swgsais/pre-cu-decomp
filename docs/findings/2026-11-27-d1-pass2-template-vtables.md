# 2026-11-27: D1 pass 2, template-instance vtables

Registry: **9,786 named functions** (was 7,360), 10.7% of 91,795 non-trivial
functions. All new rows are `rtti-slot;lineage-order`, confidence `strong`.

## Method

`vtable_names.py` previously skipped every class with template arguments
(1,083 polymorphic classes). It now treats an instance like any other class:

- The class body is the lineage template definition the crosswalk already
  resolved for the instance (`Archive::AutoDeltaVariable<int>` →
  `AutoDeltaVariable.h`), parsed by its leaf name without arguments.
- Bases written as patterns in the header (`AutoDeltaVariable<ValueType>`) are
  resolved to the concrete base from the instance's own RTTI base list, by
  leaf name. A template base that RTTI does not list is left unresolved.
- STLport instances (`_STL::*`) stay skipped: the lineage tree does not hold
  that library's 2005 headers.
- Acceptance is unchanged: computed slot count equals the binary's and the
  primary base is accepted. Names use the registry spelling of the instance
  (`docs/naming.md`).

Result: accepted classes 1,085 → 2,028; unique slot names 3,501 → 5,927.
127 instances remain skipped (STLport and instances with no lineage
definition).

| Template | Instances | Slots named per instance |
|---|---|---|
| `MessageDispatch::OwnedTransceiver` | 322 | `receiveMessage`, deleting destructor |
| `MessageDispatch::Transceiver` | 260 | `receiveMessage`, deleting destructor |
| `UIStandardLoader` | 73 | `Create`, deleting destructor |
| `Archive::AutoDeltaVariableCallback` | 63 | `set`, `unpack`, `unpackDelta`, deleting destructor |
| `Archive::AutoVariable`, `AutoArray`, `AutoDeltaVariable`, `AutoDeltaVector`, `AutoDeltaMap` | 112 | pack/unpack/delta interface |

## Validation

- No existing registry row was renamed by the pass.
- Destructor-slot size profile: the 933 new `deleting_destructor` targets have
  median 33 bytes and 90th percentile 33 bytes, identical to the 1,015
  pre-existing ones (33 / 33). A wrong slot order would put arbitrary methods
  in that slot and break the profile.

## New guard: oversized destructor slots

Four `TemplateBase<…>` instances had a 163-byte function in the destructor
slot. That is not a deleting-destructor thunk, so the lineage layout is wrong
for that class in this build. `vtable_names.py` now refuses to name a
destructor-slot target larger than 96 bytes. The guard also removed four
previously named rows (`Delta*SwitcherTemplate::deleting_destructor`); those
need a decompiled check before they return.

## Next

1. Decompile-check the eight skipped destructor slots.
2. `UIBaseObject` subtree repair (unchanged from pass 1).
3. Secondary vtables and non-virtual naming (unchanged from pass 1).
