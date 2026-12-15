# D8a sharedTerrain reconciliation — 2026-12-05

## Scope

`sharedTerrain` already held 869 reconstructed rows. The remaining D8a
actionable set is **295 `named` rows** across 14 lineage files under
`engine/shared/library/sharedTerrain/src/shared/` (generator: Boundary,
Filter, Affector*, Array2d; appearance: ServerProceduralTerrainAppearance_Cache,
ProceduralTerrainAppearance). All 14 unit files were already tracked in `src/`
(no seeding needed). Evidence on the named rows was mixed — only ~112 had
`body-review` (105 match-strong, 2 match-weak, 5 out-of-source-order); the rest
had structural evidence only (rtti-slot, tu-layout score/gap, ctor-dtor
patterns), so a fresh body review was required for all 295.

## Method

Split the 295 rows into 12 file-grouped batches (≤26 fns), dispatch `general`
subagents (read-only) to compare each decompiled target against the lineage
body with the standard quirk / TAG / drift / Iff-handler guidance, then promote
every MATCH row.

## Result

| verdict | count | disposition |
|---|---|---|
| MATCH | 283 | promoted → `reconstructed` |
| DIVERGENT | 12 | left as-is (`named`) |
| UNVERIFIABLE | 0 | — |
| **total** | **295** | |

## Divergences (left un-promoted) — all version skew, none drift

Every divergence is the target binary (`r-0.0.119.798`) being built from an
**older source revision** than the lineage. In each case the working lineage
*and* pristine upstream both contain the newer feature, so the target matches
neither — not reborn drift.

### waterType feature absent (Boundary, 7 fns)

- `0x00B730F0` BoundaryRectangle::load — switch dispatches only TAG_0000..0003;
  the TAG_0004→load_0004 case is missing (raw disasm `cmp eax,0x3`, 4-entry jump
  table; no load_0004 exists in the target).
- `0x00B735D0` BoundaryRectangle::save — writes form TAG_0003 not TAG_0004 and
  omits the `getWaterType()` insertChunkData.
- `0x00B73BA0` BoundaryPolygon::BoundaryPolygon — never stores `m_waterType`
  (lineage+pristine init `m_waterType(TGWT_water=0)`).
- `0x00B73FE0` BoundaryPolygon::load — switch lacks the TAG_0007 case; no
  load_0007 exists in the target.
- `0x00B74910` BoundaryPolygon::save — writes form TAG_0005 not TAG_0007 and
  omits `getWaterType()`.
- `0x00B74D00` BoundaryPolyline::load — only TAG_0000/0001 cases; lineage+pristine
  have TAG_0002/0003 (legacy-format loaders) too.
- `0x00B75000` BoundaryPolyline::save — writes form TAG_0001 not TAG_0003.

### legacy-random-generator guard absent (AffectorShader, 1 fn)

- `0x00B87410` AffectorShaderConstant::affect — decompiled body matches the
  source's non-legacy path exactly but is missing the leading
  `if (generatorChunkData.m_legacyRandomGenerator) { _legacyAffect(...); return; }`
  guard present in **both** lineages. A runtime null-check + call + return cannot
  be optimized away, so the target predates the legacy-random-generator feature.

### m_gain feature absent (FilterBitmap, 4 fns)

- `0x00B796E0` FilterBitmap ctor — omits `m_gain(0)` (zeroes 7 dwords not 8).
- `0x00B79750` FilterBitmap::isWithin — no `+= m_gain`, clamp `==1.0` not
  `>=1.0`, no `<0.0f` guard.
- `0x00B79A80` FilterBitmap::load — only the TAG_0000 case; source also dispatches
  TAG_0001.
- `0x00B79C40` FilterBitmap::save — TAG_0000 not TAG_0001; 5 chunk values not 6;
  no `getGain()`. Corroborated: registry has no FilterBitmap::setGain /
  load_0001, and no decompiled FilterBitmap fn touches offset 0x38 (m_gain).
  (`load_0000` itself MATCHes — the source's load_0000 also reads only 5 params;
  gain appears only in load_0001, which the binary lacks.)

## Struct-level finding (function bodies still MATCH)

- **TerrainGenerator::GeneratorChunkData** is missing a 4-byte field
  (`distanceBetweenPoles`) versus **both** lineages: objdump-verified field
  offsets are -4 from 0x0c onward (floraStaticCollidableMap@0x24 vs lineage 0x28,
  colorMap@0x1c vs 0x20, shaderMap@0x20 vs 0x24, fractalGroup@0x58 vs 0x5c;
  upperPad@0x08 unchanged). The 4 `getFloraMap` accessors
  (`0x00B89D70 / 0x00B89DE0 / 0x00B89620 / 0x00B89690`) return the correct field
  but at -4 offsets — scored MATCH (function logic sound) with the layout
  difference flagged for separate struct-level investigation, not as a function
  divergence. The already-reconstructed ctor `0x00B63250`
  (GeneratorChunkData::GeneratorChunkData) was also flagged anomalous (~0x584-byte
  struct, in-place RandomGenerator call inconsistent with the lineage's pointer
  member; possible registry misattribution) — left untouched (pre-existing,
  outside the actionable set) but worth a struct-level re-look.

## Verification

- `symbols.py check`: **161123 rows, 0 errors.**
- `recomp_plan.py` regen: sharedTerrain reconstructed 869 → **1152** (+283,
  registry lineage basis). All 42 sharedTerrain units now hold reconstructed
  functions, so every one reverts to its historical **D3** milestone — **zero
  D8a sharedTerrain units remain** (each file with divergences also holds MATCH
  fns). The 12 divergent rows stay `named`.
- All 283 promoted rows' unit files verified present in `src/` (0 missing).
- Registry diff: 283 rows changed in place; the 12 un-promoted rows untouched.