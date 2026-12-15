# Region review: unnamed engine code by address

Date: 2026-11-27

The body-review packets cover a lineage `.cpp` file only when the registry
already places at least three names in it. 11,529 non-trivial engine functions
outside the library blocks were still unnamed. They are now split into 154
address-ordered region chunks of about 80 unnamed functions each. Each chunk
carries its named neighbours as context, and reviewers search the lineage
tree by strings, callees and file order. The method is in
`docs/methods/region-review.md`.

The merge reuses `review_names.py`, with two helpers:

- `tools/python/template_args.py` copies the template arguments that a
  reviewer recorded in the evidence into the name. Without that, 40
  `CuiMediatorFactory::Constructor<T>::get` instances would collapse into one
  name. For a name that carries arguments, `review_names.py` now checks
  uniqueness against the full name.
- `tools/python/region_corrections.py` turns `correction` rows into audit
  rows.

## First four chunks (highest string share)

| Chunk | Range | Content | Named |
|---|---|---|---|
| 094 | 0x00BA91B0-0x00BC17E0 | `CuiMediatorFactory::Constructor<T>` instances, avatar-creation transceivers | 104 |
| 095 | 0x00BC1850-0x00BC42D0 | `CuiMediatorFactory::Constructor<T>` instances (40 types) | 120 |
| 076 | 0x00AE....-0x00AF.... | sharedNetworkMessages: MessageQueue memory-block managers, ChatAvatarId, CustomerService | 82 |
| 078 | 0x00B12E40-0x00B1D3F0 | sharedNetworkMessages: clientGameServer messages and Archive functions | 139 |

The four chunks named 445 functions. Two wrong names were corrected:
`MessageQueueMissionGenericRequest::pack` is
`MessageQueueCraftEmptySlot::pack`, and `MessageQueueCraftIngredients::unpack`
is `Archive::get` for `MapLocation`.

Patterns:

- The 2005 build emits each `CONTROLLER_MESSAGE_IMPLEMENTATION` class's
  `installMemoryBlockManager`, `removeMemoryBlockManager`, `operator new`
  and `operator delete` as four functions, which share the class's
  memory-block-manager global. The 39-byte `pc_foundation_mbm_remove_*`
  functions are `removeMemoryBlockManager`. The exit-chain `remove` is a
  separate thunk.
- Several destructors are reached only from exception-unwind code, which the
  exported call graph does not list as callers.
- Some 2005 layouts differ from the lineage, for example `ResourceWeights`
  elements, `MissionDetailsResponseData` (0x204 bytes) and the 1-byte
  `ObjectMenuRequestData::m_menuItemType`.

## Second four chunks

| Chunk | Content | Named |
|---|---|---|
| 096 | the last 19 `CuiMediatorFactory::Constructor<T>` groups | 58 |
| 123 | `SetupSwgSharedNetworkMessages` pack/unpack handlers, matched by `install()` registrations | 25 |
| 077 | sharedNetworkMessages: ImageDesign, quest-task, ship-hit, posture, string and NPC-conversation messages | 84 |
| 136 | sharedGame: SUI command and page archives, MatchMaking ids, ProsePackage archives, HoverPlaneHelper, AuctionToken | 36 |

These chunks named 203 functions, with no corrections. Running total for
the region review: 648.

**Check of the template-instance names.** Each of the 224
`CuiMediatorFactory::Constructor<T>::get` / `create` / `detachMediator` names
was traced to its vtable: slot 0 is `get`, 1 is `create`, 5 is
`detachMediator`. The class was then read from the RTTI type descriptor. All
224 agree with the `T` in the name. The functions of each group follow their
`Constructor<T>` in this order: get, create, detachMediator. So pairing by
position was right.

**2005-only classes.** `MessageQueueWeaponRanges` has RTTI in the binary, but
no definition in either lineage tree. Its 9 functions are identified in the
evidence and still have no name. A separate pass will name binary-only
classes from RTTI and function bodies.

## Third four chunks, and STLport names from region rows

| Chunk | Content | Named |
|---|---|---|
| 153 | `DynamicVariable.cpp`: 17 `pack` overloads, `getUTF8Length` tail, Archive get/put | 23 |
| 112 | ui: `UILowerString`, `UIManager` ContextInfo, `UIUtils` parse/format overloads | 19 + 2 corrections |
| 075 | sharedNetworkMessages transforms, auctions, customer service; sharedUtility Packed* | 87 |
| 059 | clientUserInterface: CuiLayer, CuiMediator, CuiSettings, login-manager data, IME | 34 |

Two names were corrected, both in `UILowerString`. The function at
0x010E51A0 had the name `UILowerString::UILowerString` but is
`UILowerString::updateHash`. The function at 0x010EDD00 had the name
`UIUtils::ParseColorOrPalette` but is the `UILowerString(std::string const&)`
constructor.

Reviewers name STLport template instances with full arguments
(`_STL::vector<DynamicVariableLocationData>::erase`) and mark them
`no-source-counterpart`. `review_names.py` skips that verdict, so the names
were being dropped. `tools/python/region_stl.py` collects them, together
with the odd CRT name (`strtod`). `crt_names.py --kind=stl` then merges
them: 219 names from the first twelve chunks, plus 59 from chunk 059.

Running total for the region review: 811 engine names, 278 STLport names
and 4 corrections.

**Fork relocations.** The fork moved several `Archive::get`/`put` overloads
into new `*Archive.cpp` files. Their upstream positions in the message
`.cpp` files match the 2005 link order. Reviewers cite the main-tree file and
give the upstream location in the evidence.

## Fourth four chunks

| Chunk | Content | Engine names | STLport names |
|---|---|---|---|
| 093 | `SphereTree<LocationManagerNamespace::Node*,...>` instance, PooledString, ConfigSharedUtility | 64 | 67 |
| 019 | CommunityManager, ClientTextManager, ChatLogManager, AlarmManager, CustomerServiceManager templates | 9 | 116 |
| 008 | `SphereTree<ClientRegionManager::ClientRegionSphere*,...>` instance, ResourceIconManager, inline math | 73 | 67 |
| 098 | SwgCuiStatusGround, HudSpace, Credits, AvatarLocation2; Transceiver and `getCodeDataObject<T>` instances | 33 | ~100 |

One name was corrected: `GameMusicManager::cancelMusicTrackOverride` is
`SwgCuiCreditsNamespace::unloadCredits`.

Notes:

- **SphereTree vtables.** Both `SphereTree` instances were mapped through
  their vtables. Overloaded virtuals are grouped and reversed: base slots 3
  and 4 hold `findInRange(filter)` and then `findInRange()`.
- **2005-only classes.** The binary has classes with RTTI but no lineage
  definition: `MessageQueueWeaponRanges`, `DataTableCellInt`,
  `DataTableCellFloat`, `DataTableCellString`, and SwgCuiStatusGround's
  state and posture icon code. They wait for a binary-only naming pass.
- **Template-argument spellings to unify.** `Transceiver<bool const&,...>` and
  `Transceiver<bool,...>` both appear, and so do `_Rb_tree` versus `map` for
  the same destructor.
- **UI type ids.** The 2005 `UITypeID` enum is shifted by one after
  `TUIVolumePage`, so 0x42 is `TUIEffector`. That matters wherever
  `getCodeDataObject<T>` instances are resolved by their ids.

## Fifth four chunks

| Chunk | Content | Engine names | STLport names |
|---|---|---|---|
| 070 | sharedFoundation (FPU, config, CommandLine, StaticCallbackEntry), sharedImage (18 mipmap template instances matched through jump tables), sharedInputMap | 59 | 28 |
| 099 | swgClientUserInterface pages; `getCodeDataObject<T>` and `Callback::connect/removeTarget` instances | 34 | 32 |
| 014 | `SphereTree<Object*,...>` instance (ClientWorld), ClientObject transceivers, ShipObject containers, `std::stable_sort` family | 69 | 73 |
| 003 | clientDirectInput, Game.cpp, CreatureObject.cpp, out-of-line inlines | 53 | 55 |

Seven names were corrected, all in chunk 003:

- The Game.cpp brightness/contrast accessors were shifted by one. 0x004261F0
  is `getDefaultBrightness`, 0x00426210 is `getContrast`, 0x00426230 is
  `setContrast` and 0x00426270 is `getDefaultContrast`.
- `CuiChatRoomManager::sendPrelocalizedChat` is
  `Game::debugPrintUi(Unicode::String const&)`.
- `ClientEffectManager::playClientEffect` is
  `CreatureObject::getExperiencePointMap`.
- `ClientCreateCharacter::getScaleFactor` is `CreatureObject::setScaleFactor`.

**Transceiver role, again.** Two chunks independently found that the
211-member code group `pc_messagedispatch_transceiver_emit_*` is
`Transceiver<...>::listenForAny`. The representative body reads the global
receiver info by RTTI and appends `this` to the pending adds while that info
is locked. `emitMessage` is inlined into its callers. The role and all 211
names are now `transceiver_listen_for_any`.

**Gaps in the chunks.** A chunk holds the targets plus three neighbours on
each side, so runs of already-named functions are left out. Chunk 003's
shifted run shows how reasoning by position can drift across such a gap.
The 134 remaining chunks now mark every gap with `omitted_before: N`, and
the method says not to count positions across one.

Running total for the region review: about 1,300 engine names, about 900
STLport names and 12 corrections.

## Sixth round (chunks 147, 082, 138; 128 pending)

| Chunk | Content | Engine names | STLport names |
|---|---|---|---|
| 147 | MultiFractalReaderWriter, `Range`, every `ShapeUtils` overload | 39 | 0 |
| 082 | `SphereTree<LotManager::NoBuildEntry const*,...>`, StructureFootprint, TrackingDynamics, PortalPropertyTemplate tail | 59 | 11 |
| 138 | CollisionMesh intersect/test overloads, SpatialDatabase queries, two `SphereTree` instances (CollisionProperty, Floor) | 91 | 22 |

Five names were corrected:

- `Extent::setSphere` is `ShapeUtils::transform`, the Sphere overload.
- Four tentative `tu-layout-aligned` CollisionMesh names were one slot off.
  Their `template*_fast` helpers are always inlined into the public
  `intersectAll` and `intersectRange` wrappers, which is why.

Seven `SphereTree<T,Accessor>` instances are now named in full. Each was
mapped through its vtable.

**A provisional role that was wrong for most of its group.** Of the 411
functions named `pc_misc_dtor_set_vftable_call_base_*`, 336 are 10-byte
static-destructor thunks: `mov ecx, offset obj; jmp dtor`, the atexit
targets for function-local and file-static objects. They are not
destructors that store a vftable. They are now named
`pc_misc_static_dtor_thunk_<VA>`, with the object and the destructor in the
evidence.

## Sixth and seventh rounds (chunks 128, 139, 060, 133)

| Chunk | Content | Engine names | STLport names |
|---|---|---|---|
| 128 | Waypoint transceivers and hash_map, NebulaManager `SphereTree`, ShipTurretManager | 60 (+7 Waypoint setters and releaseData) | 114 |
| 139 | `SphereTreeNode` for the collision and floor trees, BoxTree, FloorManager, Distance3d | 76 | 47 |
| 060 | CuiSettings maps, CuiDragInfo, CuiIconManager, CuiDeleteSkillConfirmation | 20 | 107 |
| 133 | CustomizationManager maps, SharedImageDesignerManager, TextIterator, MatchMakingId, three Shared*ObjectTemplates | 69 | 42 |

Five names were corrected:

- The function at 0x011D1460 is `Waypoint::~Waypoint`. It was named as a
  Transceiver constructor.
- Two `BoxTree` names (`isFlat` and a `BoxTreeNode` constructor) are STLport
  vector functions.
- Two `registerMe` file paths were fixed.

**Which template copy the client links.** The lineage tree has two copies of
each `Shared*ObjectTemplate.cpp`: one in `sharedTemplate/src/shared/template/`
and one in `sharedGame/src/shared/objectTemplate/`. The client was built from
the sharedGame copies. Those translation units hold the
`DefaultString`/`DefaultVector` static initializers and the `m_versionOk`
field, and they lack the `getCompilerIntegerParam` overrides. The 15
`registerMe` names that pointed at the sharedTemplate copy now point at the
sharedGame copy.

**Provisional roles that describe a shape.** The roles of some small helper
groups describe the body, not the function:

- `store_arg2_to_member0` groups `_STLP_alloc_proxy` constructors.
- `return_arg` groups `get_allocator`.
- `copy_member0` groups iterator copy constructors.

`wstring_base_ctor` claimed a string constructor, but the same body is a
`_Vector_base` constructor, so it is now the neutral `container_base_ctor`
(25 names). A role cleanup of the remaining shape groups follows the region
pass.

## Eighth round (chunks 053, 001, 004, 142)

| Chunk | Content | Engine names | STLport names |
|---|---|---|---|
| 053 | CuiSkillManager, CuiCombatManager, CuiActionManager, their transceivers | 31 | 59 |
| 001 | Audio.cpp template tail (containers pinned to their globals by static-init and unwind code) | 1 | 54 |
| 004 | CreatureObject.cpp tail: AutoDeltaSet / AutoDeltaVector virtuals, transceiver destructors, header inlines | 53 | 62 |
| 142 | sharedCollision helpers, SkillObject / SkillManager, StringId and SkillObject archives, SetupSharedNetwork defaults | 22 | 101 |

Four names were corrected. Two of the 2005 CuiSkillManager names sat on
2005-only code and were removed. The other two were renamed:
`CuiCombatManager::performAction` is the nested
`CuiCombatManagerAction::performAction`, and `Bresenham::Point3D::Point3D`
is `PointSetter3d::set`.

Two more classes are much older in 2005 than in the lineage, with
behaviour the later source no longer has:

- CuiSkillManager has a selected skill and profession, experience-monitor
  slots and skill surrender.
- SkillObject has a larger `SkillData` and extra datatable columns
  (PRECLUSION_SKILLS, MISSIONS_REQUIRED, MONEY_REQUIRED and others).

These are tagged `binary-only:`. They join the other 2005-only code that a
dedicated pass will name from RTTI and its own strings.

Build facts the reviewers confirmed:

- The linker does not fold identical functions. Byte-identical bodies stay
  separate, so a helper with many callers is one type's instance.
- Without member template classes (MSVC 6), each hash map's bucket vector is
  `vector<void*,allocator<pair<K const,V>>>`, with its own copy of the
  functions.
- `int32` is `long` and `uint32` is `unsigned long` (FoundationTypesWin32.h).

## Ninth round (chunks 140, 152, 088, 145)

| Chunk | Content | Engine names | STLport names |
|---|---|---|---|
| 140 | CollisionUtils (Matrix3, Collision3d slide, avoidance and hull functions, transformToCell/World), CollisionNotification | 51 | 14 |
| 152 | DynamicVariable.cpp: constructors, the 17 typed constructors and 17 `get` overloads, the `getUTF8Length` copies, AutoDeltaMap Command | 60 | 35 |
| 088 | sharedTerrain: BitmapGroup, AffectorBoundaryPoly, HeightData::Segment, ServerProceduralTerrainAppearance, the chunk `SphereTree` instance | 83 | 21 |
| 145 | swgSharedUtility tables (States, Locomotions, Postures, Attributes), WhoManager, SystemIndexBuffer, CuiAvatarCreationEmotes maps | 33 | ~120 |

Two names were corrected. The functions named `Matrix3::col2` and
`Matrix3::operator*` are `Collision3d::SingleSlide` and
`Collision3d::DoubleSlide`.

2005 observations:

- The 2005 `DynamicVariable` is 20 bytes (type, value, position) and has no
  value cache.
- A 2005-only collision-flags class backs SharedObjectTemplate's six
  `collision*Flags` fields. It has no RTTI, so its name cannot be proved.
- `WhoManager::buildResultStringList` builds four local
  `map<Unicode::String,MatchMakingCharacterProfileId>` maps that the
  lineage does not have.
- The state, locomotion and posture tables are smaller in 2005: 34 states
  against 41 in the source.
- Every swgSharedUtility translation unit begins with a static initializer
  for its own copy of `Unicode::emptyString`.

**Open question: identical-code folding.** Reviewers disagree on whether the
linker folds identical functions. Region 004 found byte-identical bodies
kept separate. Region 088 found one pointer-vector helper reached from two
element types. Both can be true, since the same container type in two files
gives one shared instance. A binary-wide check will settle it after the
region pass.

## Tenth and eleventh rounds (chunks 130, 089, 020, 129, 135, 074, 100)

These seven chunks named about 300 engine functions and about 820 STLport
instances. They cover:

- the AsteroidGenerationManager, ProceduralTerrain-chunk and Asteroid
  `SphereTree`/`SphereTreeNode` instances;
- the ends of CustomerServiceManager, MatchMakingManager, PlayerMusicManager,
  ClientSecureTradeManager and ClientEventManager;
- ShipChassis and its slot types;
- PlayerQuestData, CraftingData, the OutOfBand packager, Nebula, the Socials
  and RadialMenu managers;
- MessageManager, GameNetworkMessage, the SetupSharedNetworkMessages helpers;
- the crafting UI pages.

Five names were corrected, two of them widely called. The function at
0x00439910 had the name `Archive::get` and is `Archive::ReadIterator::get`;
it contains that function's own "read operation on null stream object"
message. The function at 0x0118B0E0 had the name `Archive::put` and is
`Archive::ByteStream::put`. Each has more than 260 callers.

**Build facts confirmed again.** This STLport configuration (MSVC 6: no
member template classes, no partial specialization) does not rebind
allocators. So every hash map's bucket vector is
`vector<void*,allocator<pair<K const,V>>>`, and each map type has its own
identical copy of these functions. That is why some provisional code groups
have hundreds of members. The 2005 `UITypeID` enum is one lower than the
current one from `TUIOpacityEffector` on: 0x49 in 2005, 0x4A in the
lineage.

**Binary-only code.** 68 region rows carry `binary-only:` evidence. They are
collected in the vault at `work/region/binary-only-rows.tsv`, for a pass that
names them from RTTI, vtable slots and strings. The largest group is
`SwgCuiHolocron`: a whole 2005 UI page with RTTI and no source, whose
virtual overrides map onto `CuiMediator` slots.

## Twelfth round (chunks 029, 007, 025) and 2005-only code

| Chunk | Content | Engine names | STLport names |
|---|---|---|---|
| 029 | client cameras, InputScheme, GameMusicManager, OverheadMap, AutoComm and Nebula space code, DraftSchematicInfo containers | 44 | 135 |
| 007 | QuestJournalManager (2005 version), CommandCppFuncs quest journal | 7 | 81 |
| 025 | PlayerObject.cpp template tail: Transceivers, AutoDelta callbacks, quest/waypoint containers | 42 | 138 |

**The 2005 QuestJournalManager is a different file.** Its `install` loads
`datatables/player/quests.iff` (columns CATEGORY, JOURNAL_ENTRY_SUMMARY,
NAME, PARENT, IS_VISIBLE, VISUAL_ORDER, ...). It builds 0x50-byte journal
entries, keeps four extra maps and owns a live alarm sound. Its public
statics are called from `SwgCuiQuestJournal`, but nothing in the binary
proves their names.

**Naming 2005-only code.**

- **Proven names.** One pass named 8 functions from RTTI, vtable slots and
  strings. The class `SwgCuiHolocron` is proven by its RTTI. Its destructor,
  `deleting_destructor`, `performActivate`, `performDeactivate`,
  `OnButtonPressed` and `OnGenericSelectionChanged` are proven by their
  `CuiMediator` and `UIEventCallback` vtable slots.
  `CuiSkillManager::setSelectedProfession` is named by its own warning
  string, and its string overload follows from it.
- **Provisional names.** `tools/python/binary_only_names.py` gives the other
  2005-only functions a provisional name that says where they live:
  `pc_<library>_<unit>_2005_<VA>`. The unit is the file the reviewer cites,
  or the file the nearest source-anchored neighbours agree on. 49 functions
  are named this way, for example `pc_game_quest_journal_manager_2005_*`
  and `pc_user_interface_cui_skill_manager_2005_*`. The reviewer's role
  description stays in the evidence.

## Thirteenth round (chunks 063, 030, 127, 118, 113)

| Chunk | Content | Engine names | STLport names |
|---|---|---|---|
| 063 | CuiChatRoomManager (enter, leave, query, invite, ban, kick, room ids) and its Transceivers | 88 | 61 |
| 030 | ShipObjectEffects, ClientSynchronizedUi, CommunityManager friend data, AlarmManager alarms, MatchMakingResult | 29 | 91 |
| 127 | sharedGame managers (language, spatial chat, universe, text, auction, mood), Quest, QuestTask, Waypoint, Location | 38 | 63 |
| 118 | the two `std::stable_sort` instances of `UITableModel::performSortOnColumn` | 0 | 44 |
| 113 | UICanvas deformers, UIBaseObject, UIScriptEngine | 24 | ~85 |

One name was corrected: `UIPage::WrapChildren` is
`UIBaseObject::IsName(const char*,unsigned long)`.

Notes from this round:

- **Upstream matches the binary.** Waypoint.cpp and UIBaseObject both use
  `std::hash_map` in the binary and in upstream; the fork switched them to
  `unordered_map`. STL rows are named `_STL::hash_map<...>`.
- **2005 differences.** The 2005 Quest has 9 string statics and no
  visibility flag, Universe has only the name map, and `WaypointDataBase`
  has no vftable. The 2005 `FloatMath.h` has no `PI_OVER_6` to
  `PI_OVER_16`.
- **Split pieces.** Three not-found branches inside CuiChatRoomManager were
  split off by Ghidra. They are now in `function_start_fixes.csv`.
- **Missing functions.** Several small UI stubs have no Ghidra function:
  `UICanvas::Reload` and the `UIBaseObject` child and property stubs, among
  others. A creation pass for them is still to do.
- **Provisional names for 2005-only code.** 83 functions now carry
  `pc_<library>_<unit>_2005_*` names.

## Spelling normalisation

Reviewers wrote const key types two ways, `pair<const X,V>` and
`pair<X const,V>`, so one instance could carry two names.
`tools/python/normalize_template_names.py` rewrites every `const T`
template argument as `T const`, putting `const` before a trailing `&` or
`*` (`const X&` becomes `X const&`), and drops spaces after template commas.
It normalised 184 names (and later 719 `T<...>const` spellings to `T<...> const`) and records each old name as `normalized-from:` in
the evidence. Spellings like `pair<T* const,V>`, the const-pointer key of a
pointer-keyed map, are correct and were left unchanged.

Rounds since the last note (chunks 107, 120, 079, 117, 010, 081, 017, 018)
added about 360 engine names and about 800 STLport names, and corrected 12
wrong names. The corrections include the four `UIUnknown` names shifted by
one, and three Object names (`ObjectNamespace::remove`,
`Object::getProperty`, `Object::asServerObject`). The whole `ObjectList`
translation unit and the `WorldSnapshot` sphere tree are now named.

## Nested-class destructors and false function starts

Region 021 found destructors of nested classes registered without their
enclosing class (`ClientDataFile::~TurretObjectData` for
`ClientDataFile::TurretObjectData::~TurretObjectData`). A registry scan for
`A::~B` with `A != B` found three more, all fixed (`ClientDataFileNamespace::LightObject`,
`SwgCuiOptKeymap::InputSchemeCallbackReceiver`, `UISliderbase::PrivateCallback`).

Reviews also found Ghidra function entries that are not function starts: a
switch case block in `Audio::getRoomTypeString` (0x004115B0) and five tail
blocks of `TrackingProjectile::alter` (0x00602BB9..0x00602CA4). They are queued
as `remove` rows in `data/target/function_start_fixes.csv` for the next
`ApplyFunctionStartFixes` run.

## Unrebound node-proxy allocators

STLport 4.5.3's `_Alloc_traits` passes the container allocator through
unchanged when member template classes are missing (`_alloc.h:415-423`), which
is the VC6 configuration (`stl_msvc.h` defines
`_STLP_NO_MEMBER_TEMPLATE_CLASSES`). A tree or list node proxy is therefore
`_STLP_alloc_proxy<_Rb_tree_node<V>*,_Rb_tree_node<V>,allocator<V>>`. 85
registry names used the rebound `allocator<_Rb_tree_node<V>>` as the third
argument; `normalize_template_names.py` now rewrites them. The
`allocator<_Rb_tree_node<V>>::deallocate` instances themselves are real
(`__stl_alloc_rebind` produces them) and are unchanged.

Region rows that name a function the registry already has under an engine
name are not applied by `region_stl.py` (it fills only unnamed and `pc_`
rows). Two such cases were found and corrected by hand
(`CuiSocialsManager::getSocialsTable` and `CuiDataDrivenPage::getClientPageId`,
both inline header getters that had been given the address of an STL
helper by call-graph propagation).

## Fork-only reconstructions cited as lineage

`SwgCuiStatMigration.cpp/.h` exist only in the fork (added 2026-07-28 in the
"Port Pre-CU Reborn client changes" commit `6e288f6c2`), not in upstream
`9494510`. 22 registry rows cite them. The class is real in the 2005 binary
(RTTI, `CuiMediatorFactory::Constructor<SwgCuiStatMigration>`), but the fork
file is a later reconstruction, so a match against it is weaker evidence than
a match against upstream source, and line numbers in it say nothing about the
original. Region 102 found three StatMigration members with no counterpart in
that file. Treat names citing fork-only files as provisional until checked
against the binary; a file is fork-only when it is missing from the upstream
worktree `<lineage-upstream>`.

## Hashtable bucket vectors

`_STL::hashtable` keeps its buckets in `vector<void*,_M_node_ptr_allocator_type>`
where the allocator type is `_Alloc_traits<void*,_All>::allocator_type`, which in
the VC6 configuration is `_All` unchanged. So the bucket vector of a
`hash_map<K,T>` is `vector<void*,allocator<pair<K const,T>>>`, a distinct
instance per map. 14 registry rows were spelled `vector<void*,allocator<void*>>`,
so several distinct instances shared one name. 9 were renamed from the
allocator argument of the `hashtable`/`hash_map` that calls them. The 5 left
(0x010E5450, 0x010E5540, 0x010F5940, 0x011D2C50, 0x011E4480) have no named
hashtable caller and still need a review.

## Win32 macro names in RTTI

`TreeFile::SearchPath` is compiled as `TreeFile::SearchPathA`: the RTTI type
string in the binary is `.?AVSearchPathA@TreeFile@@`, because `<windows.h>`
defines `SearchPath` as `SearchPathA` and the header is included before
`TreeFile_SearchNode.h`. The registry keeps the compiled name. Reconstructed
source should keep the source spelling `SearchPath`; the macro produces the
binary name again. Other Win32 API names used as identifiers (`GetMessage`,
`SendMessage`, `CreateFile`, `LoadImage`) can show the same A suffix.

## Open items from regions 039 and 011

- Call-graph lineage gave clientGame `CombatEffectsManager` names to two
  2005-only functions in the clientParticle `SwooshAppearanceTemplate` unit
  (removed). Call-graph-lineage names that point to a library other than
  the one whose address range holds the function deserve a check.
- The ctor-dtor pass named five message destructors
  `Archive::AutoVariable<T>::~AutoVariable` (corrected in region 011; the
  message's first member is an AutoVariable, so its destructor call is the
  first thing the body does). The other 33 ctor-dtor-sourced
  `~AutoVariable` names are already `tentative`; review them before relying on them.
- Three functions share one `__copy`/`__copy_ptrs` family for
  `pair<string,Unicode::String>`: 0x004FE6D0 (4 arguments, named `__copy`),
  0x004FF610 (5 arguments, `__copy`) and 0x004FFD20 (`__copy_ptrs`). One
  of the first two names is wrong; the const/non-const source type probably
  separates them.
- 0x004FEC30 / 0x004FFB70 are the only two byte-identical `unsigned short`
  fill loops; one is `fill_n`, the other `uninitialized_fill_n`, and both are
  left unnamed.

## UdpLibrary is the global-namespace copy

82 names carried a `CommoditiesUdpLibrary::` prefix from signature matches
against the later CommodityAPI.lib, which wraps the same UdpLibrary in that
namespace. The 2005 binary has no `CommoditiesUdpLibrary` string, its RTTI
names `.?AVUdpManagerHandler@@` in the global namespace, and sharedNetwork
calls these functions as the global `::UdpManager`. The prefix is dropped
(region 143 corrected 40, `normalize_template_names.py` the rest), and the
normaliser keeps it from coming back when `lib_signatures.py` is rerun.

## Pause point (2026-11-28)

Region review was paused here with 49 chunks left in `order.json` (no TSV
yet). Resume with the next chunk in `order.json` order that has no
`region-NNN.tsv`, merge with `tools/python/merge_region.sh NNN`, then
`binary_only_names.py --apply` and `normalize_template_names.py --apply`.
41 review-found function-start fixes are queued in `data/target/function_start_fixes.csv`
for the next `ApplyFunctionStartFixes.java` run in Ghidra (not yet applied).
