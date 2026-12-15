# D8a sharedMath reconciliation — 2026-12-06

## Scope

sharedMath area: 53 actionable rows across 19 lineage files, MINUS the 5
blocked SseMath.cpp rows (0x00AC0430/0x00AC0470/0x00AC0540/0x00AC0600/
0x00AC0760 — working lineage carries rewritten intrinsics, target matches
pristine; user decision, handoff §3.3) → **48-row worklist in 4 batches**.
5 files seeded raw from the working lineage; 14 already tracked. 0
unresolved relative includes.

## Method

Proven D8a workflow: 4 subagent batches (13 + 14 + 14 + 7 fns), body-review
of decompiled targets against `src/engine/shared/library/sharedMath/src/*`.
Prior "source-matched"/"divergent" statuses re-reviewed fresh (they govern).
48/48 VAs covered exactly once.

## Result

| | count |
|---|---|
| worklist | 48 |
| **promoted (MATCH)** | **38** |
| DIVERGENT | 5 |
| UNVERIFIABLE | 5 |

`recomp_plan.py` regenerated; `symbols.py check` → **161123 rows, 0 errors**.

## Divergences (5 rows)

1. **0x00ABDE30 `IndexedTriangleList::collide`** — target multiplies the
   cross-product normal by 100.0 and tests `direction.dot(normal) < 0.0`;
   BOTH sources use the unscaled normal with `< FLT_MIN`. Not an artifact
   (constant appears on all 3 components). Version skew.
2. **0x00AB7B10 `PaletteArgb::getEntry` (const)** — lineage is a pure
   forwarder to the non-const overload; the target body is a standalone
   bounds-check with no warning/error path and no call to 0x00AB7B40.
3. **0x00AB7B90 `PaletteArgb::write`** — the `fwrite != 1` failure branch
   returns false WITHOUT `fclose(file)`; lineage and pristine both close the
   handle there (handle leak in target).
4. **0x007A5EA0 `Vector::reflectIncoming`** — target computes
   `2(n·i)n − i` (= reflectOutgoing(i)); source (identical in working lineage
   AND pristine) is `reflectOutgoing(−incident)` = `i − 2(n·i)n`. Sign-flipped
   result. Confirms the prior divergent flag.
5. **0x00ABF420 `WaveForm::randomize`** — target's per-iteration `percent`
   is `(int)randomValue * 0.01` derived from the random value; source
   computes a deterministic loop-index ramp `(delta + delta*fi)*100/100`.
   Target has no delta computation and no loop-counter use. Pristine ==
   lineage → not drift.

## UNVERIFIABLE (5 rows) — PositionVertexIndexer.cpp, systematic

0x00ABE0B0, 0x00ABE170, 0x00ABE3A0, 0x00ABE640, 0x00ABE740 — the decompiled
bodies use **rb-tree** operations with **vector** values, while BOTH pristine
(`std::hash_multimap<uint32,int>`) and working lineage
(`std::unordered_multimap<uint32,int>`) specify a hash container with `int`
values. 0x00ABE740 is a "replace-and-return-old" routine, not the registered
`getVertices`. Either the lineage reconstruction or the VA mapping for this
class is unreliable — needs a re-check of container type / VA mapping before
any verdict. Left un-promoted.

## Notable confirmations

- 0x00ABB370 Rectangle2d::getCenter: prior "divergent" was a FALSE POSITIVE
  against the working lineage — pristine uses `abs(x1-x0)` but the working
  lineage deliberately uses plain `x1-x0` (documented note in Rectangle2d.h);
  target uses plain subtraction → matches working lineage. Promoted.
- SphereTreeNode allocateNodeHandle ×10: inlined `operator new(0xc)` + exact
  per-template vtable symbols (ClientRegionSphere, Object, WorldSnapshot
  Node, NoBuildEntry, ProceduralTerrain Chunk, LocationManager Node, Nebula,
  Asteroid Sphere, CollisionProperty, Floor).
- Transform2d move_p/move_l/getPosition_p/setPosition_p/rotate_* all match
  (m_matrix[0][2]/[1][2] at +8/+0x14).
- Quadratic::solveFor all branches (degenerate ±REAL_MAX, linear, det/sqrt/
  order swap); Range::enclose ×4 + random (2⁻³¹ scale); YawedBox::getCorner
  header-inline (layout m_base 0-2, m_axisX 3-5, m_axisZ 6-8, extents 9/10,
  height 0xb); OrientedBox ctor/getCorner ×2; Plane3d; VectorRgba;
  Capsule::intersectsSphere; CompressedQuaternion BINARY3 expand.

## Verification

- 48/48 VAs covered; 38 promoted, 0 missing unit files.
- `symbols.py check` → 161123 rows, 0 errors.
- SseMath.cpp (5 rows) excluded per handoff §3.3 — still blocked.