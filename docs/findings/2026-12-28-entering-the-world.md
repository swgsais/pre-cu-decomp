# What a test inside the game world finds that the login test cannot

Date: 2026-12-28. Client: `SwgClient_r.exe` 0.0.119.798.

The login test stops at character creation. A new test enters the game world with a character on a local
test server. The original code gets in and shows the full display. With all rebuilt functions live, each
crash below came from an address or a pairing that every earlier check had accepted.

| Symptom | Cause | Check for the whole class |
| --- | --- | --- |
| Blank rows in the character and galaxy lists (`0x011438C0`) | The end address of a file-local table, one past its last element, was not redirected. Many object files hold a table with the same name. | `tools/python/hook_edge_list.py` now looks up the table by name and object file, and reports references it skips (now none). |
| Crash while the colour manager starts | A name table was bound 12 bytes too low, so another table overwrote it. | Of 7,060 bound variables, compare each one's size with the start of the next. Five were wrong. |
| Crash in the toolbar icons | `basic_string::erase(position, count)` was paired with `erase(first, last)` at `0x00424540`. | Compare stack bytes, frees, allocations and memory use of each pair in use. |
| Crash in the radar | Names of interface images were compared with `CompareStringOrdinal`, which works in upper case. The original calls `_wcsicmp`, which works in lower case. The underscore then sorts on the other side of the letters, and a map used by both versions is searched in the wrong order. | List system functions that only the rebuilt library imports. |
| Crash while saving chat tabs (`0x009CF3F0`) | `_Rb_tree::erase(iterator)` was paired with `erase(key)`. Both take four bytes. | All 17 pairs of `erase(key)` were wrong. The original function calls the rebalance helper directly, which only the iterator form does. |

Two faults did not crash. Every other part of the picture was identical to the original.

| Symptom | Cause | Check for the whole class |
| --- | --- | --- |
| The character is not drawn (`0x00768660`) | `Camera::computeRadiusInScreenSpace` ignores the result of its second projection. When that fails, the original reads an unset variable that shares its stack slot with the radius, so the object counts as large. Our compiler made the difference zero. | Variables passed to a call whose result is ignored: no other case found. |
| The radar background is teal (`0x0084A94F`) | `AlterResult::cms_alterNextFrame`, a constant 0, was bound to a variable that `Missile` computes at startup. The terrain update then returned a wrong time for its next update. The constant is used in 67 source files. | `tools/python/hook_start_value_check.py` compares the stored start values of all bound variables. This was the only wrong one. |

A picture of one fixed place in the world, compared area by area with the original's picture, found both.
Leaving out half of the suspected functions at a time led to the exact function in 8 to 11 runs.

Observed: the crash addresses, the instructions of the original functions, and the import lists.
Inferred: that no other pair of this kind is left. A comparison of the tree helpers reached by 7,166 pairs
in use found none, but a helper that differs only in how it reads its argument would not show there.

Off-screen test pictures now come from the client's own back buffer, copied just before it is presented.
Asking Windows for the picture of a window outside every screen returned black.

Result: with all 37,251 live functions the client enters the world and stays there for the 111 seconds of
the test. The picture is the same as the original's, apart from the idle movement of the character. The
test does not yet move the character or open windows.

## Windows, shortcuts and walking (after round 41)

A scripted test presses 20 keyboard shortcuts and walks and turns, once with the original code and once
with all 37,251 rebuilt functions. It found two faults.

| Fault | Cause | Class check |
|---|---|---|
| Crash after the attack shortcut, in `CuiCommandTableParser::performParsing` | `dynamic_cast` to a class in an unnamed namespace gave null. The original's type name holds the source path, ours holds a hash, so the two type descriptors were never matched | `hook_type_map.py` now takes these names from the link map and matches them by class name and source file: 56 of 56 matched |
| The "Show Help" tick box stood on the wrong side of its label | `UICheckbox::AlignmentNames::Right` was bound to 0x01997E58, 4 bytes into the string that starts at 0x01997E54 | New `hook_object_start_check.py`: 2,981 objects checked. Three more were 4 bytes off: `HyperspaceIoWin` `s_callback` (0x019137D4) and the `ResourceClassObject` column names `recycled` (0x0199B21C) and `permanent` (0x0199B210) |

With the type fix, the shortcuts from the attack one onward and the walking part ran without a crash;
the shortcuts before it had already run cleanly. The four address corrections come from the original's
startup and release code. In the running client the "Show Help" tick box now stands where the original
draws it, compared in enlarged pictures of both inventory windows. The other three corrections have not been
exercised in a run. The login check passes with the corrected tables.

The personal lamp looked too bright at first, but it is right. The picture of the original had been taken
before its lamp came on. With a longer wait both light the wall alike (mean colour 125,123,106 in the
original and 122,119,103 in ours, from slightly different camera distances).

## Files compared as a whole

These files were read function by function against the original, with no difference found:

- `sharedMath`: CatmullRomSpline, CompressedQuaternion, IndexedTriangleList, PackedArgb, PackedRgb,
  SpatialSubdivision, Transform2d, VectorArgb, WaveForm, WaveForm3D
- `sharedCollision`: Bresenham, CollideParameters, Collision2d, CollisionBuckets, CollisionEnums,
  CollisionNotification, CollisionSurface, ConfigSharedCollision, ContactPoint, Containment1d, Containment2d,
  Distance2d, Intersect1d, Intersect2d, MultiList, Overlap2d, SetupSharedCollision, SimpleCollisionMesh
- `sharedObject`: AlterResult, DebugNotification, DebugYawedFloorNotification, NoRenderAppearance, TextAppearance

### The interface library (`src/external/3rd/library/ui/src`)

All 111 files with original functions were read against the original on 2026-12-28. 97 match. The other
fourteen had differences that no picture or login test had shown. Most are later-era changes that came in with
the source the rebuild started from, or guards added when that source was moved to a newer compiler. All of them
now do what the original does:

| File | Original address | What the original does |
|---|---|---|
| UIBaseObject | 0x010F2D55, 0x010F4E85, 0x010F4EDB | object hash is the address shifted right by 2 |
| UIBaseObject | 0x010F5590, 0x010F56B0 | outstanding objects are held by a pointer to the set; `DuplicateObject` has no null check |
| UIButton | 0x01115420 | a handled press or release returns true, not the "absorbs input" flag |
| UIClipboard | 0x011005A0 | `SetText` empties the clipboard after the copy and the unlock |
| UIManager | 0x010E7D8A | a mouse release over an open context menu is remembered before the menu closes |
| UIManager | 0x010E8016 | a typed character closes the context menu only when no widget took it |
| UIManager | 0x010E835A | Escape stops at a widget that has the mouse captured |
| UIManager | 0x010EA1AE | everything after `AddChild` in `PushContextWidget` happens only when the child was added |
| UIScriptEngine | 0x010F74E0, 0x010F7B40, 0x010F8D70 | tokenizer, expression tree and operator precedence |
| UISliderbase | 0x01172620, 0x011735C0, 0x011738C0 | repeat delay of a held arrow |
| UITable | 0x01140C50 | `SelectRow` does not move the mouse-down cell |
| UITable | 0x01141497 | row dragging starts at the last dragged cell |
| UITable | | grid lines have no on/off switch |
| UIText | 0x0110F8D0, 0x0110FB40 | removing leading lines keeps all the text that follows; line pointers move only when the text buffer moved |
| UITextStyle | 0x01101C80, 0x011026A0, 0x011034E0 | `MeasureText` knows nothing of line breaks; no `\^` and `\%` escapes |
| UITextStyleManager | 0x010E46F5, 0x010E4895 | largest point size is 28 |
| UITextbox | 0x01122F00 | the text before the cursor is copied without a clamp |
| UITreeView | 0x01155EF0 | scroll extent takes the width of the widget |
| UIUtils | 0x010EDD20 | trailing spaces of a colour are tested before the end |
| UIWidget | 0x01108F50 | an empty `Rotation` goes through the number parser |

Checked by script as well: every property name list, and the text of 774 `UILowerString` constants against the
address each one is bound to (no difference).

### The shared libraries (`src/engine/shared/library`)

Read against the original on 2026-12-28, every file with original functions:

| Library | Files | Files that differed |
|---|---|---|
| sharedObject | all | none |
| sharedMath | all | Vector |
| sharedFoundation | 37 | MemoryBlockManager, Os |
| sharedUtility | 27 | DataTableWriter, DataTableColumnType, Location, LocationManager |
| sharedDebug | 13 | PerformanceTimer |
| sharedFile | 14 | Iff, TreeFile |
| sharedMemoryManager | 3 | MemoryManager |
| sharedSkillSystem | 3 | SkillObject |
| sharedInputMap | 4 | InputMap |
| sharedCompression, sharedImage, sharedIoWin, sharedLog, sharedMessageDispatch, sharedRandom, sharedRegex, sharedSynchronization, sharedThread, sharedXml | 45 | none |
| sharedGame | 106 | NebulaManager, AsteroidGenerationManager, SharedImageDesignerManager, SharedObjectTemplate, SharedTangibleObjectTemplate |
| sharedNetworkMessages | 259 | SceneChannelMessages |
| sharedNetwork | 22 | TcpClient, TcpServer |

About half of the network message files were compared by script (member order, constructor parameters, message
numbers, and whether a client may send the message); the rest were read.

| File | Original address | What the original does |
|---|---|---|
| MemoryBlockManager | 0x00AA2700 | the constructor takes the global lock only for shared allocators |
| Os | 0x00AA0970 | every typed character goes through the code page conversion and carries key code 0; the whole activation value decides the focus |
| DataTableWriter | 0x01403AA0 | clears the part of the buffer that a text mode read leaves unfilled; a table name is cut at a backslash only |
| LocationManager | 0x00B9E3A0 | shuffles from the second element to the last |
| PerformanceTimer | 0x00A89B00 | `resume` starts again and keeps the time already measured |
| Iff | 0x00A93F90 | an empty block is valid |
| TreeFile | 0x00A92800 | does not skip expansions that the account flags leave out |
| MemoryManager | 0x00AC1B10 | the memory map is one 80 character row with no overrun check |
| SkillObject | 0x012AFE00 | the required missions are sorted; `isHidden` is never set or copied |
| InputMap | 0x00AAE470 | an input reset sends only the reset event, no button releases |

### Order of random draws

VC7.1 and a current compiler evaluate function arguments in a different order, so a call with a random draw in
each argument gives other numbers from the same seed. Seen in the original:

- three arguments: the second first, then the first, then the third (y, x, z; green, red, blue)
- two arguments: left to right
- `Vector::randomUnit() * scalar`: the scalar first

The rebuild now draws in separate statements in that order. This touches asteroid fields, debris, dust, nebula
effects, planet map, ship destruction, colour ramps and the crafting assembly screen.

### The client libraries (`src/engine/client/library`)

Read against the original on 2026-12-28, every file with original functions:

| Library | Files | Files that differed |
|---|---|---|
| clientAnimation | 15 | PlaybackScript |
| clientAudio | 18 | none |
| clientParticle | 29 | LightningAppearance, ParticleAttachment, ParticleEffectAppearance, ParticleEmitter, ParticleEmitterDescription, ParticleTexture |
| clientObject | 35 | DynamicMeshAppearanceShaderSet |
| clientTerrain | 34 | SpaceEnvironment, ClientProceduralTerrainAppearance_ClientChunk, ClientTerrainSorter |
| clientGraphics | 52 | Graphics, RenderWorld, StaticShader |
| clientSkeletalAnimation | 99 | BasePriorityBlendAnimation, SkeletalAnimationTemplateList, SoftwareBlendSkeletalShaderPrimitive, YawSkeletalAnimationTemplate |
| clientTextureRenderer | 10 | none |
| clientDirectInput | 5 | none |
| clientUserInterface | 131 | CuiChatManager, CuiChatRoomManager, CuiChatRoomManagerHistory, CuiConsoleHelper, CuiCraftManager, CuiDataDrivenPage, CuiIconManager, CuiInventoryManager, CuiIoWin, CuiMediator, CuiMediatorFactory, CuiMessageBox, CuiNotepad, CuiObjectTextManager, CuiRadialMenuManager, CuiSpatialChatManager, CuiTextManager, CuiWidget3dObjectListViewer, IMEManager |
| swgClientUserInterface | 202 | SwgCuiGroundRadar_WaypointPane, SwgCuiHudActionGround, SwgCuiAllTargetsSpace, SwgCuiAuctionSell, SwgCuiCommunity, SwgCuiCraftCustomize, SwgCuiCraftSummary, SwgCuiHudAction, SwgCuiInventoryContainer, SwgCuiMissionBrowser_TableModel, SwgCuiOpt, SwgCuiOptBase, SwgCuiPersistentMessageBrowser, SwgCuiResourceExtraction, SwgCuiShipChoose, SwgCuiSpaceAssignPlayerFormation, SwgCuiSpaceFlyOutPage, SwgCuiStatusGround, SwgCuiStatusSpace, SwgCuiWaypointMonitorBox, SwgCuiChatWindow, SwgCuiCommandParserDefault, SwgCuiCommandParserShipWeaponGroup, SwgCuiCraftAssembly |
| clientGame | 291 of 291 | BuildingObject, ChatLogManager, CloneWeaponActionTemplate, FadingTextAppearance, ShipHitEffectsManagerClient, SpacePreloadedAssetManager, SplitMeshTest, InputScheme, GroupObject, FireSetupActionTemplate, GrenadeLobAction, FreeCamera, DraftSchematicManager, ClientSecureTradeManager, TangibleObject, SaddleManager, CreatureController, PlayerObject, CockpitCamera, ClientObject, ConfigClientGame, ClientWaypointObject, NebulaManagerClient, DraftSchematicInfo, CreatureObject, ShipObject |
| sharedTerrain (shared) | 38 | ServerProceduralTerrainAppearance, AffectorPassable, TerrainGenerator |

| File | Original address | What the original does |
|---|---|---|
| TcpClient, TcpServer | 0x012BE000, 0x012BE1C0, 0x012CA3F0 | sockets come from `WSASocketA`, not the wide call |
| SharedObjectTemplate, SharedTangibleObjectTemplate | 0x011A9D60, 0x012286D0 | the newest template version is 9 |
| LightningAppearance | 0x007A9A00, 0x007A9A10, 0x007AB960 | always prepares and draws; positions are not limited |
| ParticleAttachment | 0x007B5740 | ending the attachment stops particle effects only |
| ParticleEffectAppearance | 0x007A8AB0 | keeps its extent in world space |
| ParticleEmitter | 0x007A244E | adds nothing to the camera scene for mesh emitters |
| ParticleEmitterDescription | all version loaders | changes orientation 3 to 2 after loading |
| ParticleTexture | 0x007B7100 | picks the frame from the time within one cycle |
| DynamicMeshAppearanceShaderSet | 0x0079C8D0 | verifies the memory manager before and after splitting |
| SpaceEnvironment | 0x0084CB10 | registers the planet object itself, with no parent object |
| ClientProceduralTerrainAppearance_ClientChunk | 0x008618D0 | keeps the passable-terrain tint in the release client |
| ClientTerrainSorter | 0x0084EDB0 | uses a 256 KB buffer and has no limit on vertices |
| ServerProceduralTerrainAppearance | 0x00B7EB40, 0x00B7F7B0 | counts a chunk when it is created, not when it is added |
| AffectorPassable | 0x00B88C70 | needs an amount above the threshold, not equal to it |
| TerrainGenerator | 0x00B63D20, 0x00B65730 | leaves a layer early when it has nothing to affect; computes plane and vertex normals in one plain pass |
| Graphics | 0x00755CD0 | `setFog` does not store the values it passes on |
| RenderWorld | 0x00766B60 | the portal hook always updates the portal object |
| StaticShader | 0x00769AC0, 0x00769BD0, 0x00769CA0 | the constructors leave `m_usesVertexShader` unset |
| BasePriorityBlendAnimation | 0x00832D80 | runs the update again after each change of state |
| SkeletalAnimationTemplateList | 0x007DE810 | removing an XML create function compares the search result with the end of the other map |
| SoftwareBlendSkeletalShaderPrimitive | 0x00808340 | `collide` does not store the time of the hit |
| YawSkeletalAnimationTemplate | 0x0080EDE0 | the XML loader passes on the node itself, not its first child |
| CuiChatManager | 0x009E8AB0 | `install` sets the default chat style |
| CuiChatRoomManager | 0x00A29000, 0x00A2BAF0, 0x00A2C6A0, 0x00A2CC90, 0x00A2DB50 | leaving a room uses `kick`; entering a room does not test the result code; removing a moderator reads the invite history and announces an added moderator |
| CuiChatRoomManagerHistory | 0x00A6FC40, 0x00A6FD90 | keeps invitations in a map of their own |
| CuiConsoleHelper | 0x00913BE0, 0x00913F20 | getting the text to append takes no append mode |
| CuiCraftManager | 0x00989320, 0x00989D00, 0x00989DA0 | listens for commands being removed as well as added |
| CuiDataDrivenPage | 0x00A7C780 | text substitution has no special case for a doubled percent sign, and appends with the original length |
| CuiIconManager | 0x009D5A10 | one icon style lookup, without a second try in the space styles |
| CuiInventoryManager | 0x008D9AF0, 0x008D9CA0, 0x008D9E70 | opening an item counts references and asks the server only for containers that are not on a creature |
| CuiIoWin | 0x0093D510, 0x0093D5B0 | the pointer toggle count is set to at least one, and the forced toggle calls `setPointerToggledOn` |
| CuiMediator | 0x009C0690 | the destructor detaches the registered objects directly and drops the popup help pointer without a release |
| CuiMediatorFactory | 0x00883BA0, 0x00883CD0 | `install` and `remove` do not call into CuiMediator |
| CuiMessageBox | 0x00895DE0 | the default button is added before the others |
| CuiObjectTextManager | 0x008A7CD0, 0x008A7DD0, 0x008A7F20, 0x008A8030 | head offsets are stored and returned as they are, without smoothing |
| CuiNotepad | 0x013BC850, 0x013BCA70 | loading and saving stop when there is no file path |
| CuiRadialMenuManager | 0x0096A1B0, 0x0096C860, 0x0096BDB0, 0x0096C600 | the server notify state takes an 8-bit menu type; the test for aggressive creatures is not negated; the popup pointer is cleared |
| CuiSpatialChatManager | 0x0091B6C0 | secondary command lines are not registered as chat types |
| CuiTextManager | 0x008A1C50 | the clip rectangle covers the whole screen |
| IMEManager | 0x009B4FF0 | the hook functions are always registered |
| CuiWidget3dObjectListViewer | 0x00A50050, 0x00A51120 | the effects flag is parsed directly, and the detail override is formatted as a number |
| SwgCuiGroundRadar_WaypointPane | 0x00FFFE10 | the arrow is placed at its own location and turned about half its size |
| SwgCuiHudActionGround | 0x00E29EE0 | the ship choice window is opened after the parking request |
| SwgCuiAllTargetsSpace | 0x00EE88E0 | no lower bound is applied before the clamp (0x00EE8CD3 to 0x00EE8D06) |
| SwgCuiAuctionSell | 0x00C43FD0 | the description is always cleared first |
| SwgCuiCommunity | 0x00F6FD50, 0x00F71040 | the sub pages, the done button and the tabs must exist; titles are looked up with the skill object |
| SwgCuiCraftCustomize | 0x00D17730, 0x00D17980 | the name box stays empty for a name with wide characters; the prototype branch does not set the name |
| SwgCuiCraftSummary | 0x00D3682A | order of operations in the percentage |
| SwgCuiHudAction | 0x00EDBAA0 | the planet map action does not test for a player |
| SwgCuiInventoryContainer | 0x00E7FF00, 0x00E801F0 | no check for a cached viewer whose object is gone |
| SwgCuiMissionBrowser_TableModel | 0x00E8D660 | the payment column is an integer column |
| SwgCuiOpt | 0x00D58A40, 0x00D59310 | every option page must exist |
| SwgCuiOptBase | 0x00FF0290, 0x00FF04A0, 0x00FF0690 | order of operations in the float slider conversions |
| SwgCuiPersistentMessageBrowser | 0x00D69230 | an attachment is named by the size of the list, not by a counter |
| SwgCuiResourceExtraction | 0x00D7B6A0 to 0x00D7C040 | eight callbacks do nothing for a harvester other than the open one |
| SwgCuiShipChoose | 0x00DEAF60 | order of the calls when the terminal is set |
| SwgCuiSpaceAssignPlayerFormation | 0x00DCD880 | order of operations in the vertical position |
| SwgCuiSpaceFlyOutPage | 0x00EE53F0 | pressing the button of a visible tab does not close it |
| SwgCuiStatusGround | 0x00BCF530 | subtracts where `->` was meant (0x00BCF5A2), so the bar is always deactivated |
| SwgCuiStatusSpace | 0x00FFA760 | the constructor does not register the page |
| SwgCuiWaypointMonitorBox | 0x00D445B0 | the list is resized once to the number of active waypoints, which also gives the height |
| SwgCuiChatWindow | 0x00F3C860 | going to the previous tab does nothing without tabs |
| SwgCuiCommandParserDefault | 0x01013B21 to 0x01013B50 | the `bug` command is present |
| SwgCuiCommandParserShipWeaponGroup | 0x01996C48 | the help text of the fire command |
| SwgCuiCraftAssembly | 0x00CFDFA0 | five lists reserve 10 entries, not 20 |
| BuildingObject | 0x0070DBB0 | the constructor adds the yawed floor notification (0x0070DC3A to 0x0070DC44) |
| CloneWeaponActionTemplate | 0x005FFC20 | the weapon object is used first, the fallback name only without one |
| FadingTextAppearance | 0x0056C6E0 | the owner must be in the world and have a parent; text is queued only when its position projects, without a clamp at the top of the screen |
| ChatLogManager | 0x005C2260 | the file length is read and the byte order mark written before the file handle is tested (0x005C22BB to 0x005C22F0) |
| SpacePreloadedAssetManager | 0x005831F0 | the counter of loaded assets is not reset outside space |
| ShipHitEffectsManagerClient | 0x005710A0 | the warning for a sound that fails to load does not depend on audio being enabled |
| SplitMeshTest | 0x005050B0 | the randomization setting is on by default (0x00505269) |
| InputScheme | 0x006E1880, 0x006E1B40 | confirming a reset only resets from the chosen type; the modal chat setting is applied only for a scheme that asks for it and is not modeless |
| GroupObject | 0x0067C510 | every member found by name is reported as the leader |
| FireSetupActionTemplate | 0x005FEAD0 | the variables are taken with a plain cast, without a type test |
| GrenadeLobAction | 0x006FB0C0 | the effect position is taken before the grenade is removed |
| FreeCamera | 0x006DBAA0 | the mouse walk message moves the camera; the turn message is not handled |
| DraftSchematicManager | 0x004EC2A0 | the warning is given the whole pair |
| ClientSecureTradeManager | 0x005E13F0 | a pending request counts only when it is for the same player |
| TangibleObject | 0x0063F130 | the attached object is deleted directly |
| SaddleManager | 0x006470B0 | loading the rider pose map reserves room in the saddle appearance table, as the original does |
| CreatureController | 0x00639100 | the two parts of the movement are tested separately against zero |
| PlayerObject | 0x0065FD80 | the language test compares a negated value, as the original does |
| CockpitCamera | 0x00581270 | the yaw is clamped, and the camera is moved in two steps |
| ClientObject | 0x01878618 | ids of client-only objects start at 10 to the power of 15 |
| ConfigClientGame | 0x00503600 | two viewer settings are read twice |
| ClientWaypointObject | 0x00527420 | a location that is not a number is replaced by the origin |
| NebulaManagerClient | 0x0052EBA0 | loading a scene stops without a space terrain appearance |
| DraftSchematicInfo | 0x006B79D0 | the colour slot name belongs to the function (0x01919B34) |
| CreatureObject | 0x0042ECF0, 0x004377A0 | the constructor gives the group inviter no source object and does not set the scale; in space the inviter is always the ship |
| ShipObject | 0x0053EC30 | the acquisition state is updated without a target too, and for every type of ship |
| SwgCuiMediatorFactorySetup | 0x00BBA510 | the second skill page is registered right after resource extraction |
| LocalizationManager | 0x0118D060, 0x0118CF10, 0x0118DC40, 0x0118E1D0, 0x0118E3A0 | the text of an unknown id replaces the value; only the English name counts as English; a table is released by name from both maps |

### Functions missing from the list

The function list came from the decompiler, which leaves out code that is
reached only from exception handlers. A scan of call and jump targets that start
after padding, on a 16 byte boundary, found 4,533 functions without a row
(2026-12-28). 2,942 of them only return, 238 only jump to another function, and
most of the rest are STLport instances. About forty are small accessors of
game classes, named from their callers and from the order of the members.

### Standard library instances

2,195 STLport functions that were already matched by address now count as
rebuilt: the original uses STLport 4.5.3 and `src/` builds the same headers
(2026-12-28). 2,244 more
functions run from the rebuilt code, 2,190 of them STLport.

- `allocator<char>::deallocate` at 0x012F0CF0 takes one argument (it removes
  4 bytes), our instance takes two. A rebuilt function that is matched but not
  live jumps back to the original, so this one wrong match stopped the client
  in `OptionManager::load`. The match is blocked; a changed number of argument
  bytes must block a match before the first test, not after it.
- `_Rb_tree::_M_insert` reads 8 bytes into the tree in our build and not in the
  original: that is the address of the empty comparator, not a member.
- `~pair` with a string and a container: only the choice of which destructor is
  expanded in place differs.

More instances were matched through the functions that call them
(`tools/python/hook_stl_pairs.py`, about 560). Three things went wrong on the
way and changed the tools:

- **Overloads that take the same argument bytes look the same to a caller.**
  `erase(iterator)` and `erase(key)`, `append(count, char)` and
  `append(first, last)`, `vector(allocator)` and the copy constructor each push
  the same number of bytes. Six wrong vector constructors had gone live in the
  round before (0x004BAF70, 0x004BB730, 0x008F3FE0, 0x00D87320, 0x00FD9160,
  0x00FD92D0: the originals only clear three members) and are taken out again;
  six `erase` matches were wrong too but not live. The matcher now leaves these
  members out, and a pair of this kind is only made after reading the body.
- `tools/python/hook_stub_check.py` lists a leaf original of up to ten
  instructions that is matched with a copy at least four times its size that
  makes a call. It finds all twelve of these.
- 0x0083BC60 was named `__insertion_sort`, but its loop starts at the first
  element and never compares with it: it is `__unguarded_insertion_sort_aux`.
  With the wrong name the client read before the start of the array.
- `TrailAppearance::LocalShaderPrimitive::getLength` starts at 0x00795EA0, not
  at 0x00795EC0, which is in the middle of it. A search for other rows that
  start in the middle of an instruction or of straight code found none.

A wrong match of a function that is *not* live still does harm, because the
rebuilt copy then jumps to the wrong original. A test with the old list of live
functions and the new build shows this; a test with the new list can hide it.
