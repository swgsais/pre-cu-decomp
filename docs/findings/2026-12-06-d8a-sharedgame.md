# D8a sharedGame reconciliation — 2026-12-06

## Scope

sharedGame (largest remaining D8a area): 695 actionable rows (named /
source-matched / divergent with lineage) across 89 lineage files, 38 subagent
batches (≤28 fns each). 1989 area==sharedGame named rows have EMPTY lineage
(binary-only) — not reconcilable, left as-is.

Seeding: 63 files copied raw from the working lineage into `src/` (none were
tracked; no unresolved relative includes). 26 files already tracked.

## Method

Proven D8a workflow (docs/HANDOFF-d8a-2026-12-06.md §1): survey → seed →
batch → 8-concurrent `general` subagents doing body-review of
`<decomp-vault>/decompiled/<4hex>/<va>.c` against
`<rig>/repo/src/<lineage-path>` → verdicts
MATCH/DIVERGENT/UNVERIFIABLE → promote MATCH → regen plan → check.

Two batches died on step exhaustion (batch 22 at 43 steps, batch 31 at 41
steps, both mid-analysis with no verdict list). Batch 22 was re-dispatched
whole (6 fns); batch 31 was split into two halves (11+11) and re-dispatched.
All 695 VAs covered exactly once; no hallucinated-batch content detected.

## Result

| | count |
|---|---|
| worklist | 695 |
| **promoted (MATCH)** | **593** |
| DIVERGENT (left named/source-matched) | 101 |
| UNVERIFIABLE | 1 |

`recomp_plan.py` regenerated; `symbols.py check` → **161123 rows, 0 errors**.

## Divergences (102 rows, 36 files) — by root cause

### Version skew — target older than BOTH lineages (97 rows)

The target binary (SwgClient_r-0.0.119.798) was built from source revisions
predating the pinned lineage. Pristine == working lineage on every point
unless noted, so none of these are drift.

1. **Command / CommandTable (5)** — binary `Command` is an older revision:
   ~0x88 bytes, 6 strings, no `m_commandCategory`/`m_addToCombatQueue`…
   `m_fromServerOnly`; `getStringIdForErrorCode` has a 7-entry table (no
   `state_must_have_prose`) and no bounds check; `loadCommandRow` reads
   `defaultTime` (deprecated in both sources), lacks the `R:` stateRequired
   loop, `target`, warmup/cooldown/toolbar fields.
   VAs: 0x011BB300, 0x011BB4A0, 0x011BB690, 0x011BB8E0, 0x011BC4D0.
2. **AssetCustomizationManager UCMP (3)** — target reads UCMP as compact
   3-byte entries (`getChunkLengthLeft(3)`, stride ×3, byte fields); working
   lineage validates dual encoding, pristine is wide-only 6-byte
   (`sizeof(VariableUsage)`). Matches neither.
   VAs: 0x01240D90, 0x01241230, 0x01241330.
3. **ConfigSharedGame::install (1)** — missing final
   `KEY_FLOAT(movementThresholdForActionValidation, 0.5f)`; pristine and
   lineage are byte-identical and both contain it. VA: 0x011AA4B0.
4. **GameObjectTypes (2)** — `install` lacks the whole
   `got_exclusion.iff`/`typeExcludedFromCommodities` block (call-graph
   confirms no DataTable calls); `getTypeByName` walks `typeStrings` with
   `_stricmp` instead of `stringTypes.find(toLower())`.
   VAs: 0x011B1EB0, 0x011B57D0.
5. **HyperspaceManager::install (1)** — no synthetic `space_home_location`
   insertion; the string is absent from the binary entirely (feature
   predates target). VA: 0x011F0F40.
6. **MatchMakingCharacter* (12)** — whole-class layout skew: PreferenceId
   region class is `{MatchMakingId, int, int, string, string}` not
   `{BitArray, string}`; ProfileId region class carries wstring + 4 strings +
   int beyond the lineage's MatchMakingId-only; Result dtor frees 5 strings
   vs empty lineage dtor. Working lineage == pristine for all three files.
   VAs: 0x01255540, 0x01255970, 0x01255A30, 0x01255A60, 0x01255D90,
   0x01255FB0, 0x012566D0, 0x012569F0, 0x01256C60, 0x013A3710, 0x00636C00,
   0x00636CD0. (0x01255A40, 0x01256E00 promoted — their own bodies match.)
7. **NebulaManager::loadSceneData (1)** — target gates the whole body on
   `strncmp(sceneId,"space_")==0` as an early-out; lineage calls getTable for
   every scene and gates only the WARNING. VA: 0x011D5480.
8. **PlayerQuestData (10)** — target class has NO `m_hasReceivedReward`
   handling: all 4 ctors omit the init, `operator!=`/`operator=`/copy-ctor
   handle 5 fields vs 6, get/put archive 5 fields, unpack format string is
   `"%lu:"` not `"%lu %hi:"`. Pristine also has the member.
   VAs: 0x01233270, 0x012332A0, 0x012332E0, 0x01233320, 0x01233370,
   0x01233560, 0x012335B0, 0x01233600, 0x0066AA80, 0x0066F260.
9. **PvpData (2)** — binary computes
   `Crc::normalizeAndCalculate("imperial"/"rebel")` at runtime; both sources
   hardcode the constants "for optimization". VA: 0x013A2090, 0x013A20B0.
10. **QuestManager / QuestTask (6)** — target is a pre-waypoint,
    pre-force-accept build: install omits 3 Iff/DataTable loads (unabandonable/
    unacceptable/forceAccept); `loadQuests` takes a bool and eagerly creates
    Quests (lineage fills only the name map); remove omits 3 set::clear();
    `getQuest(uint32)` is a pure lookup (no on-demand creation);
    `getQuest(CrcString)` looks up a different map directly; QuestTask ctor
    lacks waypoint/entrance/chanceToActivate/questControl init.
    VAs: 0x0119D0F0, 0x0119D160, 0x0119D4F0, 0x0119D500, 0x0119D570,
    0x011CBA70.
11. **SetupSharedGame::install (1)** — missing 11 install calls
    (SharedBuffBuilderManager, ObjectUsabilityManager, CollectionsDataTable,
    LfgDataTable, GuildRankDataTable, CitizenRankDataTable,
    SharedBuildoutAreaManager, GroundZoneManager, Waypoint, SharedSaddleManager,
    CombatDataTable); pristine == lineage here. VA: 0x0119C9C0.
12. **SharedImageDesignerManager (2)** — target Session has an extra member
    at +0x45 (populated from message +0x54) used by `isSessionValid`
    (designerId==recipientId / terminalId rejection) and `updateDesignType`
    (statMigrationRequested) instead of `designType == DT_STAT_MIGRATION`.
    Headers identical pristine/lineage; the lineage .cpp ADDS
    DT_STAT_MIGRATION support pristine lacks ("this was for stat migration,
    and shouldn't be called anymore") — the target is a third variant.
    VAs: 0x01220A40, 0x01221880.
13. **SharedObjectTemplate / SharedTangibleObjectTemplate (4)** — target
    carries 6 `collision*` params absent from BOTH lineages and lacks
    `m_forceNoCollision` (27 params vs 22); both loads compare
    `TAG(0,0,0,9)`=0x30303039 vs sources' `TAG(0,0,1,0)`=0x30303130; tangible
    load lacks the `clientVisabilityFlag` branch.
    VAs: 0x011A5640, 0x011A5870, 0x011A9D60, 0x012286D0.
14. **ShipChassisSlotType enum −3 (7 + 8 dependent)** — binary
    `SCST_num_types`=112 vs sources' 115 (target lacks cargo_hold/
    modification_0/modification_1); weapon_first 12 vs 15. All inlined enum
    constants differ; logic identical. ShipChassisSlotType VAs: 0x011E3FA0,
    0x011E4220, 0x011E4290, 0x011E4310, 0x011E4330, 0x011E4360, 0x011E4380
    (0x011E4390 promoted — weapon count 100 identical). Dependent 112-vs-115
    loop bounds: ShipChassisSlot 0x01234350; ShipComponentAttachmentManager
    0x011F6180, 0x011F6F90, 0x011F7A40; ShipTargeting 0x011FBED0.
15. **ShipChassisSlot (2 more)** — `canAcceptComponentType` rejects type≥11
    vs SCT_num_types=13 (0x01234660); `getLocalizedSlotInformation` has a
    2-string signature with no compound-name logic vs lineage's 4-arg version
    (0x012351B0).
16. **ShipComponentType (5)** — binary `SCT_num_types`=11 vs sources' 13
    (no cargo_hold/modification), confirmed five ways in the decompile.
    VAs: 0x012547D0, 0x012549D0, 0x01254A30, 0x01254AB0, 0x01254B10.
17. **ShipComponentWeaponManager (6)** — target `Data` stores 5 separate flag
    bytes (datatable cols 4–8, no beam flag) vs lineage's single `int8 flags`
    bitfield with 6 bits. VAs: 0x011E4E70, 0x011E5200, 0x011E5230, 0x011E5260,
    0x011E5290, 0x011E52C0.
18. **ShipDynamicsModel::model (1)** — zone-clamp boundary 192.0f (verified
    in .rdata 0x15fefd8) vs 32.f in BOTH sources. VA: 0x011E5640.
19. **SuiPageData (6)** — target class lacks `m_associatedLocation` (5-member
    vs 6-member lineage class; `m_maxRangeFromObject` sits at 0x28 directly
    after `m_associatedObjectId`). VAs: 0x0124CEC0, 0x0124CF60, 0x0124D700,
    0x0124D970, 0x0124DA80, 0x0124DB70.
20. **TravelManager (3)** — target predates the name→index map and any-hop
    least-cost routing: `getNumberOfPlanets`/`getPlanetIndex` read
    `ms_planetNameList` (vector) instead of `ms_planetNameToPlanetIndexList`
    (map) — behaviorally equivalent; `load` has no A*/least-cost section.
    VAs: 0x01251240, 0x01251670, 0x012519B0. (Note: working lineage
    TravelManager.cpp:378 uses `ms_anyHopLeastCostRouteList` where pristine
    uses `ms_singleHopRouteList` — a lineage bugfix, unrelated to the target.)
21. **Waypoint (4)** — target color table has 8 entries vs sources' 10
    (Invisible..Entrance); loop bounds/clamps verified at byte level.
    VAs: 0x011D16C0, 0x011D1720, 0x011D1910, 0x011D2390.
22. **WearableEntry (7)** — binary class is an older 4-member version
    (appearanceString, arrangement, networkId, objectTemplate); both lineages
    define 6 members (+ weaponSharedBaselines/sharedNpBaselines shared_ptrs +
    isWeapon archive logic); call-graph confirms no AddRef/Release/Baselines
    ops anywhere. VAs: 0x00B948E0, 0x00B949D0, 0x00B94AD0, 0x00B94BC0,
    0x00B94C60, 0x00B94CA0, 0x00445C20.
23. **AsteroidGenerationManager::loadStaticFieldDataForScene (1)** — missing
    the `strncmp(sceneName,"space_",6)` early-out present in both sources
    (verified absent three ways). VA: 0x011E61A0.

### Drift — target == pristine ≠ working lineage (2 rows)

- **TextManager (2)** — working lineage carries defensive x64 fixes
  (backstop, bounds-checks, empty-word skip, upper-cap) in
  `getAppropriateWord` and `checkText`; the binary matches pristine.
  VAs: 0x011CD350, 0x011CDB90. Reverting the lineage to pristine would fix.

### Registry misattribution (3 rows — do NOT promote; name fixes needed)

- **0x011FB0E0** (UNVERIFIABLE) — registry says
  `AttachmentKey::AttachmentKey` but the body is the compiler-generated
  `std::map` lower_bound/find helper for AttachmentKey-keyed maps (called by
  getComponentHitRange 0x011F7B80). No lineage function corresponds.
- **0x0120B120** (DIVERGENT) — registry says
  `ProfessionInfo::getEqVector` but the body is `getProfessionInfo`
  (s_profVector scan + _stricmp); the real getEqVector was inlined into
  getDefaults (0x0120C1E0). Re-attribute to getProfessionInfo.
- **0x005313B0** (DIVERGENT) — registry says `Nebula::getAmbientSound` but
  the bytes (`mov eax,ecx; mov ecx,[ebp+8]; mov edx,[ecx]; mov [eax],edx; ret 4`)
  are an out-param copy, not a string-ref getter; the real getter is
  header-inline and likely inlined away.

## Notable MATCH confirmations

- GameLanguageManager::install reproduces the lineage's exact alphabet bug
  ("h" pushed twice, no "i", 26 pushes).
- MountValidScaleRangeTable 0x012583F0: Ghidra rendered `<` but raw bytes
  (`fld/fcomp/test ah,0x41/jp`) confirm `<=` — matches lineage ternary.
- ShipDynamicsModel 0x011E55F0: decompiler swapped if/else branch order —
  algebraically identical.
- GameScheduler::alter 0x0119E040: `-(elapsed*-60.0f)` fold == lineage's
  `+ (unsigned long)(elapsed*60)`.
- OutOfBandPackager: all 5 deleting_destructor entries are the
  scalar-deleting-dtor `param&1` artifact over empty `~OutOfBand<T>`.

## Verification

- 38 batches, 695/695 VAs covered exactly once (no missing, no extras).
- 63 seeded files; 0 unresolved relative includes; 0 tracked files overwritten.
- 0 promoted rows with missing unit files.
- `symbols.py check` → 161123 rows, 0 errors.