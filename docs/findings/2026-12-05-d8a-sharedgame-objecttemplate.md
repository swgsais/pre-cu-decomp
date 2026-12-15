# D8a/sharedGame/objectTemplate — SharedObjectTemplate.cpp reconciliation

Date: 2026-12-05
Scope: first unit of the sharedGame/objectTemplate D8a chunk (24 units, ~383 fns).
SharedObjectTemplate.cpp is the base object-template class (50 registry fns).

## What was done

- Seeded `src/engine/shared/library/sharedGame/src/shared/objectTemplate/SharedObjectTemplate.cpp`
  from the pristine lineage (2260 lines).
- Reconciled all 50 functions against the decompiled target via a subagent
  (body-review). Result: **47 MATCH, 3 DIVERGENT, 0 UNVERIFIABLE**.
- Promoted the 47 matching functions to `reconstructed` (area `sharedGame`,
  unit `src/.../SharedObjectTemplate.cpp`). The 3 divergent functions stay `named`.

## Key finding — template-parameter set divergence (ctor / dtor / load)

The 3 divergences share ONE root cause: the target's `SharedObjectTemplate` has a
**different TFD template-parameter set** than the lineage.

- **Target: 27 params.** The ctor (0x011A5640) constructs 27 params (indices
  0…0x1a); the dtor (0x011A5870) mirrors them; `load` (0x011A9D60) has 27 strcmp
  branches. Indices 12–17 are six `IntegerParam`s
  (`collisionMaterialFlags`, `collisionMaterialPassFlags`, `collisionMaterialBlockFlags`,
  `collisionActionFlags`, `collisionActionPassFlags`, `collisionActionBlockFlags`)
  at offsets 0x1e0–0x258. There is **no `forceNoCollision`** branch.
- **Lineage: 22 params.** `SharedObjectTemplate.h:390-411` declares 22 params, the
  last being `BoolParam m_forceNoCollision` (h:411); there are **no collision-flag
  params** anywhere in the lineage. `load` (cpp:2183-2226) has 22 branches and ends
  with `forceNoCollision`.

Layout math confirms it exactly: target params run 0x1c→0x340 (landing on
`m_templateVersion`), object size 0x358; param sizes StringIdParam=0x48,
StringParam=0x1c, Integer/FloatParam=0x18, BoolParam=0x14.

**The 44 getters are unaffected** — each still reads its correct logical param (the
offsets differ only because of the layout shift), so none of them diverge.

## Status of the divergent functions

`SharedObjectTemplate::SharedObjectTemplate` (0x011A5640), `::~SharedObjectTemplate`
(0x011A5870) and `::load` (0x011A9D60) remain `named` — they are NOT promoted until
the lineage's TFD block / `load` / header are reconciled to the target's 27-param set
(add the six collision params, remove `forceNoCollision`; the lineage's
`getForceNoCollision` at cpp:2050 and its `testValues` entry at cpp:2125 would become
dead once reconciled). This is a layout-affecting reconciliation, tracked as a TODO.

## Syntax-check note

SharedObjectTemplate.cpp does NOT syntax-check on this rig: the sharedGame header
chain pulls in `cc-stubs/include/archive/ByteStream.h`, whose
`Archive::ReadException::what()` has a looser exception specification than
`std::exception::what() const noexcept` (a GCC 14 error). This is a stub-env
limitation for this unit (the Archive stub predates the noexcept fix), not a problem
with the reconciliation. The 47 promoted functions are body-reconciled against the
target; full compile validation is deferred to the D8 Windows build. The evidence tag
used is `reconstructed:2026-12-05;reconciled:subagent-body-review` (no
`syntax:g++-m32`, since the unit does not syntax-check here).

## Next

- Reconcile the remaining objectTemplate units (SharedCreatureObjectTemplate 62,
  SharedVehicleObjectTemplate 28, SharedDraftSchematicObjectTemplate 41, and the
  ~18 smaller ones). The lineage sources for the six largest are already copied to
  src/.
- Reconcile the SharedObjectTemplate ctor/dtor/load param set (the 3 divergent fns).

## SharedTangibleObjectTemplate.cpp (second unit, 71 registry fns)

Seeded from the lineage (2892 lines) and reconciled all 71 against the target via a
subagent (body-review). Result: **70 MATCH, 1 DIVERGENT, 0 UNVERIFIABLE**. Promoted
the 70 matching functions to `reconstructed`; `load` (0x012286D0) stays `named`.

The single divergence is `SharedTangibleObjectTemplate::load` (0x012286D0), with two
independent mismatches:

1. **Missing TFD param `clientVisabilityFlag`.** The lineage `load` has a 10th
   else-if (cpp:1450) for `clientVisabilityFlag` (member `IntegerParam
   m_clientVisabilityFlag`, h:315; getter `getClientVisabilityFlag`, h:282). The
   target `load` has only **9** branches and no `clientVisabilityFlag`. Corroborated:
   the target references no `clientVisabilityFlag` string; the target layout puts
   `m_customizationVariableMappingAppend` at 0x3f9 and `m_templateVersion` at 0x3fc
   (a 2-byte gap, too small for an IntegerParam); no `getClientVisabilityFlag` symbol
   exists in the target vault. So the 2005 target **lacks** the clientVisabilityFlag
   param the lineage carries — the *opposite* direction from the SharedObjectTemplate
   sibling's "target has 6 extra collision-flag params".
2. **Version-check constant.** Target: `if (getHighestTemplateVersion() != 0x30303039)`
   (digit '9', ≈ TAG "0009"); lineage: `!= TAG(0,0,1,0)` (digit '1', "0010"). A
   version bump between the target build and the lineage revision.

The rest of `load` matches (TOTS tag gate, DERV base-template block, paramCount loop,
the 9 handlers' vector offsets / append / loaded flags, StructParamOT/IntegerParam/
StringParam new + loadFromIff + push_back, exitForm + SharedObjectTemplate::load).
All 70 other functions match on API calls, constants, member offsets and control flow.

## SharedCreatureObjectTemplate.cpp (third unit, 61 registry fns)

Seeded from the lineage (3390 lines) and reconciled all 61 against the target via a
subagent (body-review). Result: **61 MATCH, 0 DIVERGENT, 0 UNVERIFIABLE**. All 61
promoted to `reconstructed`.

SharedCreatureObjectTemplate's decompiled bodies are fully consistent with the seeded
lineage — no movement/collision-getter divergences, and no param-set divergence in its
own `load`/dtor (the 22 TFD params match exactly; member layout derived and
self-verified: m_gender@0x408 … m_cameraHeight@0x764 ends at m_templateVersion@0x77C,
m_movementTable@0x784). The sibling-class divergences (SharedObjectTemplate's extra
collision-flag params, SharedTangibleObjectTemplate's missing clientVisabilityFlag +
version tag) do NOT propagate into this derived class's own functions.

Four items that looked like divergences were investigated and cleared:
- getGender/getNiche/getSpecies/getRace: the `switch(m_dataType)` + weighted-list
  iteration is the inlined `TemplateBase::getValue()`, not extra logic.
- load version constant: target `!= 0x30303133` == lineage `TAG(0,0,1,3)` (the TAG
  macro token-pastes digits: TAG_DIGIT_3=33 → 0x30303133). Cross-checked
  TAG(D,E,R,V)=0x44455256, TAG(S,C,O,T)=0x53434f54.
- createCustomizationDataPropertyAsNeeded: a decompiler symbol misresolution
  (getClassPropertyId vs fetchCustomizationData); structure identical.
- The delta getters use pure float arithmetic `(value*0.01+1)*baseValue`, semantically
  identical to the lineage's `baseValue ± baseValue*(value/100.0f)`.

## SharedVehicleObjectTemplate.cpp (fourth unit, 27 registry fns)

Seeded from the lineage (1516 lines) and reconciled all 27 against the target via a
subagent (body-review). Result: **27 MATCH, 0 DIVERGENT, 0 UNVERIFIABLE**. All 27
promoted to `reconstructed`.

SharedVehicleObjectTemplate reconciles cleanly — unlike its siblings
(SharedObjectTemplate 27-vs-22 params, SharedTangibleObjectTemplate
clientVisabilityFlag/version-tag), this class shows **no** param-set or version-tag
divergence in its own code. Its `load` (0x0122DAF0) has exactly the 7 lineage param
names (speed, slopeAversion, hoverValue, turnRate, maxVelocity, acceleration, braking)
mapping to the correct members (m_speed[5]@0x408 … m_braking@0x4f8), and the version
constants TAG(S,V,O,T)=0x53564f54, TAG(D,E,R,V)=0x44455256, TAG(0,0,0,0)=0x30303030 all
match. Member layout is self-consistent (sizeof=0x518 matching `create`'s
`operator new(0x518)`). Its `load` delegates to `SharedTangibleObjectTemplate::load`
(0x012286D0) at the end, so any sibling param-set divergence lives in that base
function, not here.

## SharedDraftSchematicObjectTemplate.cpp (fifth unit, 37 registry fns)

Seeded from the lineage (1231 lines) and reconciled all 37 against the target via a
subagent (body-review). Result: **37 MATCH, 0 DIVERGENT, 0 UNVERIFIABLE**. All 37
promoted to `reconstructed`.

The lineage is a complete body-level match for all 37 target functions. No
divergences. The version/tag constants are all verified equal via the TAG macro's
digit token-pasting (registerMe targets TAG(S,D,S,C)=0x53445343, TAG(S,I,S,S)=
0x53495353, TAG(D,S,S,A)=0x44535341; load block-name TAG(S,D,S,C), DERV
TAG(D,E,R,V)=0x44455256, version TAG(0,0,0,3)=0x30303033). No TFD param-set
divergence in this class's own functions — `load` handles exactly the three declared
params (slots, attributes, craftedSharedTemplate) and the dtor destroys exactly the
declared members (m_slots vec@0x360, m_attributes vec@0x370, m_craftedSharedTemplate
StringParam@0x380). Virtual-call slots resolved via the registry (getHighestTemplate
Version=slot 16/0x40, load=slot 13, ObjectTemplate::releaseReference=slot 2,
StructParam<ObjectTemplate>::deleting_destructor=slot 2). The sibling-class
param-set/version-tag divergences do not manifest in this class's own functions.

## SharedShipObjectTemplate.cpp (sixth unit, 11 registry fns)

Seeded from the lineage and reconciled all 11 against the target via a subagent
(body-review). Result: **11 MATCH, 0 DIVERGENT, 0 UNVERIFIABLE**. All 11 promoted
to `reconstructed`.

SharedShipObjectTemplate's own functions show no param-set divergence — its `load`
(0x011CFCA0) handles exactly its 4 TFD params (cockpitFilename/hasWings/
playerControlled/interiorLayoutFileName) and delegates the rest to
SharedTangibleObjectTemplate::load (0x012286D0). Version constants all expand
identically (TAG(S,S,H,P)=0x53534850, TAG(D,E,R,V)=0x44455256, TAG(0,0,0,4)=
0x30303034). Member offsets are self-consistent (m_cockpitFilename@0x408 …
m_templateVersion@0x468; `create` allocates 0x470 = sizeof). Three spots that looked
suspicious were verified as decompiler/registry artifacts, not divergences:
createCustomizationDataPropertyAsNeeded's 4th callee is fetchCustomizationData (not
getClassPropertyId, per the call-graph); the getters' switch(m_dataType) + weighted-
list + static-dummy guard is the inlined TemplateBase::getValue(); the dynamic_cast
source/target descriptors are consistent with the lineage.

## Batch: BattlefieldMarker + Weapon + TerrainSurface + Building (4 units, 37 fns)

Seeded from the lineage and reconciled all 37 against the target via a subagent
(body-review). Result: **37 MATCH, 0 DIVERGENT, 0 UNVERIFIABLE**. All 37 promoted
to `reconstructed` (area sharedGame).

- **SharedBattlefieldMarkerObjectTemplate** (12 fns): own TFD params {numberOfPoles,
  radius}; version TAG(0,0,0,1)=0x30303031 matches.
- **SharedWeaponObjectTemplate** (9 fns): own TFD params {weaponEffect,
  weaponEffectIndex, attackType}; version TAG(0,0,0,4)=0x30303034 matches.
- **SharedTerrainSurfaceObjectTemplate** (10 fns): own TFD params {cover,
  surfaceType}; version TAG(0,0,0,0)=0x30303030 matches. Derives from ObjectTemplate
  and correctly has no base-template load call.
- **SharedBuildingObjectTemplate** (6 fns): own TFD params {terrainModification
  FileName, interiorLayoutFileName}; version TAG(0,0,0,1)=0x30303031 matches.

All version constants match after TAG() token-paste expansion; each class's own TFD
param set is complete (none extra/missing); the base-class param-set divergences do
NOT manifest in these 37 (the derived `load`s only handle their own params and
delegate to SharedTangibleObjectTemplate::load, a separate function).

## Batch: 14 small objectTemplate units (81 fns promoted)

Seeded from the lineage and reconciled against the target via a subagent (body-review).
Result: **84 MATCH, 0 DIVERGENT, 0 UNVERIFIABLE** (84 = 6 fns × 14 classes; 81 carry a
direct lineage-line mapping and were promoted — SharedIntangibleObjectTemplate's
deleting_destructor 0x012254C0 and ~SharedIntangibleObjectTemplate 0x012254F0 are
compiler-generated/tentative with no lineage line, but their bodies match). All 81
promoted to `reconstructed` (area sharedGame).

Classes: Cell, ConstructionContract, Factory, Group, Guild, Installation, Intangible,
ManufactureSchematic, Mission, Player, ResourceContainer, Static, Universe, Waypoint.
All are clean instances of the shared object-template pattern (deleting_destructor,
~Class, registerMe, create, getHighestTemplateVersion, load); the lineage `.cpp` files
are near-identical (only the base-class ctor/load/testValues callee and a DataLint.h
include differ), and every decompiled body matches. The `create` new-sizes are
internally consistent with the hierarchy (SharedObjectTemplate-derived 0x360;
Intangible/Universe-derived 0x368; Tangible-derived 0x410 — each = base size + 8 for
m_templateVersion + m_versionOk). The base-class param-set divergences (SharedObject
Template 27-vs-22 TFD params; SharedTangibleObjectTemplate missing clientVisability
Flag) are base-class issues that do not surface as code-structure divergences in these
derived units — they only show up indirectly in the absolute `create` new-sizes, which
are consistent with the target's own base-class layout. The `DataLint::isEnabled();
m_versionOk=false;` in every `load` matches (DEBUG_WARNING is a NOP in non-_DEBUG
builds, so the call is retained but the store is unconditional).