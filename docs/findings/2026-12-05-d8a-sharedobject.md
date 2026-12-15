# D8a/sharedObject — reconciliation chunk

Date: 2026-12-05
Scope: the sharedObject D8a units (29 units, ~462 named fns). The sharedObject area
was already largely reconstructed (692 reconstructed / 136 named before this chunk);
this chunk reconciles the remaining D8a units.

## Workflow

Same as the sharedGame/objectTemplate chunk: seed the unit's `.cpp` from the pristine
lineage into `src/`, reconcile every function against the decompiled target via a
subagent (body-review), promote the matching functions to `reconstructed` (area
sharedObject), regenerate the plan, `symbols.py check` = 0, commit + push.

## Units reconciled so far

### ObjectTemplate.cpp (base class, 20 registry fns)

Seeded from the lineage and reconciled all 20 against the target via a subagent
(body-review). Result: **20 MATCH, 0 DIVERGENT, 0 UNVERIFIABLE**. All 20 promoted to
`reconstructed`.

ObjectTemplate is the root object-template class (the sharedGame object-template
classes derive from it). All bodies match. Three cases that looked suspicious were
confirmed non-divergences:
- `load` / `saveToIff`: the decompiled bodies are empty because the lineage's
  `DEBUG_FATAL` / `DEBUG_WARNING` macros expand to `NOP` in the release (non-`_DEBUG`)
  client — compiled-out debug macros, not source divergence.
- `createObject() const`: `operator new(0xa0)` + `Object::Object(this,
  NetworkId::cms_invalid)` — the `.data` global is `NetworkId::cms_invalid` (passed by
  const ref); the null-check is SEH-frame noise.
- `derivesFrom`: the decompiler renders the non-virtual recursion as a chain-walking
  loop; the two inlined byte-compare blocks are the inlined `strcmp(getName(), ...)`.
  Semantics identical.

The constructor's `*param_1 == param_1[1]` is the inlined `!filename.empty() ? c_str()
: "<NULL>"` selection (snprintf size 0x207 = MAX_PATH*2-1 = 519); `install`'s extra
`0,0` args are `ExitChain::add`'s defaulted `priority=0, critical=false`; `m_baseData`
at offset 0x18 is consistent across ctor/dtor/addReference/releaseReference/loadFromIff/
derivesFrom.

### Batch: ObjectTemplateList + ObjectList + ObjectWatcherList + AppearanceTemplateList (4 units, 83 fns)

Seeded from the lineage and reconciled against the target via a subagent (body-review).
Result: **79 MATCH, 4 DIVERGENT, 0 UNVERIFIABLE**. The 79 matching functions promoted
to `reconstructed` (area sharedObject); the 4 divergent ObjectWatcherList functions stay
`named`.

- **ObjectTemplateList** (20 fns): all match.
- **ObjectList** (21 fns): all match.
- **AppearanceTemplateList** (21 fns): all match.
- **ObjectWatcherList** (17/21 match, **4 DIVERGENT**): the 2005 target's
  ObjectWatcherList is an earlier revision that lacks the `skipCellRegionOfInfluence`
  feature and the `isInWorld()` guard in `alter()`:
  - `ObjectWatcherListNamespace::setRegionOfInfluenceEnabled` (0x00B53BC0): lineage
    takes 3 params (object, enabled, skipCell) with a `getCellProperty()` early-return
    branch; the target is a 2-param function with no skipCell branch.
  - `ObjectWatcherList::setRegionOfInfluenceEnabled` (0x00B54510): lineage passes
    `m_skipCellRegionOfInfluence`; the target passes 2 args, never reads that member.
  - `ObjectWatcherList::ObjectWatcherList` (0x00B53C10): lineage has a 4th member
    initializer `m_skipCellRegionOfInfluence(false)`; the target lacks it.
  - `ObjectWatcherList::alter` (0x00B543B0): lineage skips in-world objects
    (`!obj->isInWorld()`); the target checks only `obj && isInitialized()` — it alters
    in-world objects the lineage skips.
  The lineage's `setSkipCellRegionOfInfluence` (ObjectWatcherList.cpp:452) has no
  counterpart in the target's 21-function set, corroborating the feature's absence.
  These are genuine lineage-vs-target divergences (the target predates the feature);
  the 4 functions stay `named` until the lineage is reconciled to the target revision.

### Batch 2: CustomizationData dirs + SlotIdManager + ConfigSharedObject + CachedNetworkId + LotManager + Portal (7 units, 121 fns)

Reconciled against the target via subagents (body-review), split into smaller batches
after the first 121-fn agent ran out of steps. Result: **117 promoted, 4 divergent
(stay named), 1 registry mislabel corrected**.

- **CustomizationData_LocalDirectory** (19) + **CustomizationData_RemoteDirectory**
  (18): all 37 match.
- **SlotIdManager** (16) + **ConfigSharedObject** (13): all match. ConfigSharedObject
  `install` matches all 12 keys in order with correct sections/defaults (portalScale
  1.1f, keepTime 15f, keepEpsilon 5f, containerMaxDepth 9, AlterScheduler section).
- **CachedNetworkId** (16): 15 match + **1 registry mislabel corrected**. The function
  at 0x00B30020 was registry-named `operator==` (lineage line 120, `return m_id == id`)
  but its body computes `m_id != id` (returns 0 when equal) — an exact match for the
  lineage's `operator !=` (line 125). No separate `operator!=` function exists, and a
  shipping client cannot have an inverted `operator==`, so this is a registry mislabel:
  re-labeled to `CachedNetworkId::operator!=` (line 125) and promoted. (`m_object` is a
  `mutable Watcher<Object>` member; the apparent extra WatchedByList add/remove around
  `m_object` assignments is the inlined Watcher<T> operator=/ctor/dtor.)
- **LotManager** (19): 17 match, **2 divergent** — `canPlace` public (0x00B4C1A0) is
  missing the lineage's `getHeight() < 0.0f → return false` guard, and `canPlace`
  private (0x00B4CA80) is missing the `getBoxTestRect().isWithin()` gate before
  `boxExtent.grow()`. Both are "target missing a guard the pristine lineage has" —
  consistent with those guards being added after the 2005 build. Stay `named`.
- **Portal** (20): 18 match, **2 divergent** — `createDoor` (0x00B53500) has an extra
  entry guard `isPassable() && !isDisabled()` the lineage lacks, and `isPassable`
  (0x00B53910) is missing a cell-access check. Stay `named`.

### Batch 3: the remaining 17 sharedObject units (207 fns promoted + 1 misattribution fix)

Reconciled the final 17 sharedObject D8a units via four subagents (body-review).
Result: **206 promoted + 1 registry misattribution corrected; 12 divergent (stay
named)**.

- **PortalPropertyTemplate** (70 .cpp-lineage fns): all match. One registry
  misattribution corrected: 0x00B2BD40 was registry-named
  `PortalPropertyTemplate::getPortalOwnersList` (lineage PortalPropertyTemplate.h:287)
  but its body is `CellProperty::getPortal` (CellProperty.cpp:1165: `m_portalObjectList`
  @0x2c → `front().portalList` → `operator[](portalIndex)`); the real getPortalOwnersList
  is inlined into callers. Re-labeled to `CellProperty::getPortal` and promoted.
- **AlterScheduler** (40 .cpp-lineage fns match): 3 divergent — `AlterSchedulerNamespace::
  remove` (00B3FAE0), `AlterScheduler::install` (00B3FEF0), `AlterScheduler::alterSingle
  Object` (00B40ED0). All three share one root cause: the target predates the
  CrashReportInformation dynamic-text feature (the `s_crashReportInfo` buffer and its
  add/remove/snprintf integration); the string "Alter Killing: %s\n" is absent from the
  entire binary. (The 2 macro-generated ObjectInfo::install/remove have no lineage path
  and were not caught by the lineage-match promotion.)
- **CustomizationData** (32 match): 5 divergent — `mountRemoteCustomizationData`
  (00B32A50, missing `nonExistentLeafDirectoryOk` guard) plus the persistence-format
  cluster `loadLocalDataFromString` (00B33020), `saveToByteVector` (00B33B70),
  `restoreFromByteVector` (00B33E30), `restoreFromByteVector_1` (00B33F70): the 2005
  target is a version-1-only format while the lineage carries a later version-2 (utf8)
  + STRICT_DATA-hardened revision.
- **StructureFootprint** (5 match): 2 divergent — the ctor (0x00B4B090) and `load_0000`
  (0x00B4B400): the target's StructureFootprint has no `m_boxTestRect` member (the
  lineage header declares `Rectangle2d m_boxTestRect`, which would place `m_data` at
  0x20; the target uses `m_data` at 0x10).
- **PortalPropertyTemplateList** (3 match): 1 divergent — `fetch` (0x00B497E0) lacks
  the lineage's `TreeFile::exists` not-cached guard (a post-NGE fix).
- **CustomizationData_Directory.h** (0 promoted): 1 divergent — `Directory::Directory`
  (0x00B589D0); the body is rbtree-header init, not the m_owner-store ctor, so the
  tentative registry mapping is likely wrong (flagged, left `named`).
- **SetupSharedObject** (10), **ArrangementDescriptor** (9), **SlotDescriptor** (8),
  **CustomizationIdManager** (7), **NetworkIdManager** (6), **ArrangementDescriptorList**
  (5), **SlotDescriptorList** (5), **SlotId** (3), **ScheduleData** (1), **AlterResult**
  (1), **Hardpoint** (1): all match.

## Remaining sharedObject D8a units (not yet reconciled)

PortalPropertyTemplate (71), AlterScheduler (45), CustomizationData (37),
AppearanceTemplateList (21), ObjectWatcherList (21), ObjectList (21), LotManager (20),
Portal (20), ObjectTemplateList (20), CustomizationData_LocalDirectory (19),
CustomizationData_RemoteDirectory (18), SlotIdManager (16), CachedNetworkId (16),
ConfigSharedObject (13), and smaller ones. The lineage sources for the largest are
already copied to `src/`.