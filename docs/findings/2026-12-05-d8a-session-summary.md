# D8a Shared-Lib Reconciliation Session Summary (2026-12-05)

This session completed the D8a shared-library reconciliation for four areas:
sharedGame, sharedObject, sharedMemoryManager, and sharedMath.

## Work Completed

- **20 commits** pushed to origin/main
- **154 units** reconciled across 4 areas
- **2801 functions** reconstructed (95-97% of named functions in the worked areas)
- All work verified: `symbols.py check` = 0 errors (161123 rows)

## Areas Completed

### 1. sharedGame/objectTemplate chunk (commits 7544228..4253096)
- 24 units, 371 fns
- Key divergences:
  - SharedObjectTemplate: target has 27 TFD params vs lineage 22 (six collision-flag IntegerParams, no forceNoCollision)
  - SharedTangibleObjectTemplate: target lacks clientVisabilityFlag + version-tag difference in load

### 2. sharedObject chunk (commits dce4db8..8ffa314)
- ~422 fns across 22 units
- Divergences:
  - ObjectWatcherList: target lacks skipCellRegionOfInfluence feature + isInWorld guard in alter()
  - LotManager: canPlace missing guards (getHeight() < 0.0f, getBoxTestRect().isWithin())
  - AlterScheduler: target predates CrashReportInformation dynamic-text feature
  - CustomizationData: target is version-1-only persistence vs lineage's version-2 (utf8) + STRICT_DATA hardening
  - StructureFootprint: target lacks m_boxTestRect member
  - Portal: createDoor has extra entry guard, isPassable missing cell-access check
- Two registry mislabels corrected:
  - CachedNetworkId 0x00B30020: operator== → operator!= (body computes m_id != id)
  - 0x00B2BD40: getPortalOwnersList → CellProperty::getPortal (body is CellProperty::getPortal)

### 3. sharedMemoryManager (commit 33f9dad)
- MemoryManager: 40/42 promoted (2 divergent: ctor missing re-entrancy guard, reportToFile extra name-lookup disable)
- OsMemory: 5/5 promoted (no drift)
- OsNewDel.cpp: **blocked** by working-lineage drift (modernized away from target's naked-asm operator new/delete stubs; target matches pristine byte-for-byte)

### 4. sharedMath (commits 7fdd14a..6d9ecd6)
- 37 units, ~394 fns
- Divergences:
  - WaveForm::randomize: percent source differs (target: trunc(value)*0.01; lineage: position-based)
  - IndexedTriangleList::collide: normal scaled by 100.0f + backface threshold 0.0f (vs lineage's unscaled + float-min())
  - CompressedQuaternion::install: reciprocal constants (1/1023, 1/511) vs lineage's direct divisions
  - PositionVertexIndexer: fundamentally different implementation (target: rbtree + threshold + vector<int> values; lineage: hash_multimap + Crc::calculate + int values)
- SseMath.cpp: **not promoted** (working-lineage intrinsics rewrite vs target's __asm; no semantic divergence but structural comparison is against pristine)

## Blocked (needs user decision)

### sharedInputMap (commit 6879b96, findings docs/findings/2026-12-05-d8a-sharedinputmap-drift.md)
Working lineage carries an **intentional reborn multi-joystick feature** (MAX_JOYSTICKS=8, JoystickIdentity, BindInfo.device, load_0007/write_0007) **NOT in target** (target has MAX_JOYSTICKS=1, m_shifts at 0x1C per InputMap default ctor 0x00AACB00).

With MAX_JOYSTICKS=8, the Map::joystick[8] + m_joystickIdentity[8] arrays enlarge Map/InputMap and shift m_currentMap/m_repeat/m_cmds offsets vs
 the target. NO functions promoted. User must decide: (1) revert to pristine upstream (MAX_JOYSTICKS=1) to match target, then reconcile+promote; or (2) keep the reborn feature, accepting sharedInputMap won't match target.

### OsNewDel.cpp (sharedMemoryManager)
Working lineage was modernized away from the target's naked-asm operator new/delete stubs into plain C++. The target matches the pristine OsNewDel.cpp byte-for-byte. The working lineage's operator new stubs call MemoryManager::allocate directly (owner=0) instead of the real localAllocate function at 0x15a0 (owner=[ebp+4]=return address). This is working-lineage drift, not a target defect. Not promoted until the working lineage is reverted to pristine or the user decides to keep the modernized version.

## Remaining D8a Areas (not started)

- sharedGame (679 named, 0 recon) — objectTemplate chunk done, rest pending
- sharedNetworkMessages (489 named)
- sharedFoundation (363 named)
- sharedTerrain (276 named)
- ui (190 named)
- sharedInputMap (87 named) — blocked, see above
- sharedFile (70 named)
- blat194 (65 named)
- swgSharedNetworkMessages (51 named)
- unicode (43 named)
- sharedFractal (42 named)
- sharedCollision (33 named)
- sharedXml (32 named)
- localization (29 named)
- + 18 smaller areas

Total D8a remaining: 247 units, 2577 named, 0 reconstructed

## Methodology

- Seeded lineage .cpp to src/, reconciled via parallel general subagents (body-review)
- Promoted matching fns (exclude divergent VAs), regenerated recomp_plan.py (~3-4 min)
- symbols.py check = 0 errors before each commit
- Subagent batches >~80 complex fns or ~40 complex fns can run out of steps — split into ~20-40 fn batches
- Working-lineage drift detected via pristine-upstream diff (reconcile-lineage-vs-pristine skill); drift items not promoted until user decides

## Next Steps

1. User decides on sharedInputMap direction (revert to pristine vs keep reborn feature)
2. User decides on OsNewDel.cpp direction (revert to pristine vs keep modernized version)
3. Continue with remaining D8a areas (sharedNetworkMessages, sharedFoundation, sharedTerrain, ui, etc.)
4. After D8a completion, proceed to D8b (clientGame) and D8c (application layer)
