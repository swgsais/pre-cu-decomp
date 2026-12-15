# D8a sharedCollision reconciliation — 2026-12-06

## Scope

sharedCollision area: 155 actionable rows (all `named`) across 16 lineage
files — CollisionUtils.cpp 63, MultiList.cpp 27, BoxTree.cpp 23,
CollisionResolve.cpp 11, CollisionProperty.cpp 6, FloorTri.cpp 6,
CollisionWorld.cpp 5, CollisionMesh.cpp 3, and 8 files with 1–2 rows.
PREFIX `engine/shared/library/sharedCollision/`. All 16 files already
tracked (no seeding needed). 76 area==sharedCollision named rows have EMPTY
lineage (binary-only) — not reconcilable, left as-is.

Note: the handoff's "33 named" estimate was stale units.csv data; the
registry-derived actionable count is 155.

## Method

Proven D8a workflow: 13 subagent batches (≤20 fns; three >24 batches split),
body-review of decompiled targets against
`src/engine/shared/library/sharedCollision/src/shared/core/*` (+ extent/).
155/155 VAs covered exactly once.

## Result

| | count |
|---|---|
| worklist | 155 |
| **promoted (MATCH)** | **153** |
| DIVERGENT | 2 |

`recomp_plan.py` regenerated; `symbols.py check` → **161123 rows, 0 errors**.
sharedCollision D8a units: 3 → **0** (area complete).

## Divergences (2 rows)

1. **0x0129D8E0 `BaseClass::BaseClass`** (BaseClass.h:15) — registry
   misattribution: the body writes 5 dwords and stores
   `MultiListHandle::vftable` — it is `MultiListHandle::MultiListHandle
   (BaseClass*, int)` (MultiList.h:21), not the empty `BaseClass() {}`.
   Pristine == working lineage here. Do not promote; name fix needed.
2. **0x01264320 `CollisionWorldNamespace::handleTerrainImpassability`** —
   target missing the `terrainObject->hasPassableAffectors()` guard (lineage
   CollisionWorld.cpp:137) and the `allowSlide` branch (always takes the
   slide path). Pristine byte-identical to working lineage → not drift;
   target genuinely differs from both. `hasPassableAffectors()` is
   non-inline (TerrainObject.cpp:790), so its absence is a real semantic gap.

## Notable confirmations

- BoxTree: MBM macro operator new/delete, 40-byte BoxTreeNode layout
  (m_box 0x00–0x17, m_index 0x18, m_userId 0x1C, children 0x20/0x24),
  templateTestOverlapRecurse instantiations (AxialBox/Line3d/Ray3d/Segment3d),
  templateTestIntersectSided (Line3d/Ray3d/Segment3d) — all match.
- CollisionEnums ComposeAxisTests: CR_Outside=0…CR_TouchingOutside=5 enum
  chain verified pair-by-pair including the Overlap+Boundary→TouchingOutside
  exception.
- CollisionUtils Matrix3 (invert NaN-aware det guard, multiply, rows/cols),
  slide/twist helpers (SingleSlide 0.99996/-0.866/cos15/cos85 constants,
  DoubleSlide 0.0017453 acute threshold), convex-hull/tangent utilities,
  CalcAvoidanceThetas/Point overloads (ShapeType 0/1/3/4/5, ExtentType
  9/4/3 dispatch) — all match.
- CollisionResolve 0x0129E240 lengthSquared: vault decompile dropped the x87
  block; raw disassembly confirms x²+y²+z² — binary matches lineage.
- MultiList: nColors=2, node layout (m_next 0x4/0x8, m_prev 0xC/0x10,
  m_list 0x14/0x18, m_data 0x1C), ctor member reordering artifact — all match.
- FloorTri IndexedTri/ConnectedTri ctor/read/write trios; epsilonEqual
  bool-return bit-packing artifact — match.
- CollisionWorld testFloorCollision PathWalkResult {2,4,10} =
  DoesntEnter/WalkOk/ExitedMesh; terrainChangedCallback ±2000.0f bounds.

## Verification

- 155/155 VAs covered; 153 promoted, 0 missing unit files.
- `symbols.py check` → 161123 rows, 0 errors.
- sharedCollision D8a units: 0 remaining.