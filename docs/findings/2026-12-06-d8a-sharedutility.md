# D8a sharedUtility reconciliation — 2026-12-06

## Scope

sharedUtility area: 108 actionable rows across 16 lineage files —
TemplateParameter.h 66 (template-instantiation header), LocationManager.cpp
15, PooledString.cpp 4, InstallationResourceData.h 3, DataTableColumnType.cpp
3, and 11 files with 1–2 rows. PREFIX `engine/shared/library/sharedUtility/`.
3 files seeded raw from the working lineage; 13 already tracked. 0 unresolved
relative includes.

## Method

Proven D8a workflow: 7 subagent batches (13–20 fns), body-review of
decompiled targets against `src/engine/shared/library/sharedUtility/src/shared/*`.
TemplateParameter.h batches carried the template-instantiation note (lineage
file = template definition; deleting_destructor = compiler-generated scalar
deleting dtor). 108/108 VAs covered exactly once.

## Result

| | count |
|---|---|
| worklist | 108 |
| **promoted (MATCH)** | **104** |
| DIVERGENT | 4 |

`recomp_plan.py` regenerated; `symbols.py check` → **161123 rows, 0 errors**.

## Divergences (4 rows)

1. **0x00B911E0 `consumePackedObjVarIntField`** (DataTableColumnType.cpp) —
   target checks only `c=='|'` then `isdigit(c)`; BOTH sources have
   `else if (c != '-' && !isdigit(c)) break;`. Target differs from both →
   version skew (negative ints would fail to parse in the target).
2. **0x014022D0 `getTableNameFromTabFile`** (DataTableWriter.cpp) — target
   calls `rfind('.')` then `rfind('\\')` only; sources use
   `find_last_of("\\/")` (backslash OR slash). Target never strips a `/`
   separator. Differs from both → version skew.
3. **0x011CFFA0 `TableAllocator::~TableAllocator`** (Location.cpp) —
   **DRIFT**: target does `delete s_planetCrcStringTable` with no null store;
   working lineage added `= 0`, pristine has none. Target matches pristine.
4. **0x013FFA60 `DynamicVariableParamData::DynamicVariableParamData`**
   (TemplateParameter.h:865) — target ctor heap-allocates (`M_allocate(8)` +
   3-pointer init at offset 4; the complete dtor 0x013FCE70 confirms @4 is a
   heap buffer freed with size @12-@4); lineage default ctor is an empty SSO
   std::string with `memset(&m_data,0,4)`, no alloc. Pristine identical to
   lineage here → not drift; registry's `match-strong` evidence for this VA
   is contradicted.

## Notable confirmations

- TemplateParameter.h (66 rows): all template instantiations faithful —
  nested Struct dtors (Range=2 members, DieRoll=3), operator= with inlined
  cleanData switch-copy, cleanData ×9 instantiations byte-identical structure,
  ~TemplateBase ×10 (param&1 guards = artifact), getValue ×5 (weighted-list
  recursion + dummyReturn), createNewParam ×4 (alloc sizes 0x18/0x18/0x14/
  0x1c match class sizes), getRange/getDieRoll match Random::random/
  randomReal (IM=2147483647, 4.656613e-10 = 1/IM).
- LocationManager Node: MBM macro funcs match
  MEMORY_BLOCK_MANAGER_IMPLEMENTATION_WITHOUT_INSTALL(Node, true, 0, 0, 0);
  install/remove are jmp-thunks; intersectsObject resolves to
  SphereTreeNode::findInRange. Working-lineage vs pristine differ only in
  requestLocation (not in batch) → no drift exposure.
- Packed* headers: set() clamp/scale x87 arithmetic not rendered by the
  decompiler (systematic artifact); get() scale constants (0.007874016=1/127,
  0.24414808=8000/32767) render exactly.
- StartingLocationData Archive get/put both skip y (offset 0x1c) — matches
  lineage.

## Verification

- 108/108 VAs covered; 104 promoted, 0 missing unit files.
- `symbols.py check` → 161123 rows, 0 errors.