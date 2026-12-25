# Hybrid client: hook gate, ui vtable layout, localization coupling (2026-12-07)

Target `SwgClient_r 0.0.119.798` (hash-locked). Local game data in an untracked workspace outside the repo.

## Gate history (each earlier gate gave a false pass)
| Gate | Why it failed |
|---|---|
| alive 9 s, no data | no data: startup only |
| `ui.log` >= 150 lines | crash 10 s later at splash proceed |
| + 8 s settle | crash after the intro (about 150 s) |
| + 40 s settle, intro skipped | passed, but the login dialog showed `[UI]:CPT_LOGIN` |
| + pixel oracle (`hook_visual.py`) | current gate |

Intro skip: client args `-- -s ClientGame skipSplash=1 skipIntro=1` (strings `skipIntro`/`skipSplash` in the target).
Pixel oracle: the login dialog crop vs an unhooked baseline; good = 0.0000, broken strings = 0.0066 (threshold 0.002).

## Result
2,985 hooks (`data/recomp/hook_allow.txt`) give a login dialog pixel-identical to the unhooked client.
Culprits found by function-level bisect are in `hook_denylist.csv`. `StringId`/`LocalizedString*` hooks are
coupled (the recompiled table layout is not what original code reads): hooking some without the others crashes.

## ui: seeded headers declare 7 virtuals the target lacks
`vtable_layout_check.csv`: UIBaseObject 29 target slots vs 32 in the header; derived classes differ by 3, 5 or 7.
Three layers, confirmed against the target vtables read from the exe:
- UIBaseObject +3: `GetPropertyGroups`, `GetCategories`, `GetPropertiesInCategory`
- UIWidget +2: `RenderText`, `WrapChildren`
- UIPage +2: `GetPreviousChild`, `GetNextChild`

Dropping `virtual` on those 7 (85 declarations, 73 headers) moves the layout check for UI classes from
93 accepted / 80 base-rejected / 3 count-mismatch to 173 accepted / 0 base-rejected / 3 count-mismatch
(scratch copy, then applied to `src/`). UIDeformerRotate and UIDeformerWave (38 vs 37) were a checker artifact: `Notify` overrides a secondary-base
(`UINotification`) virtual and was counted as a new primary slot; dropping the redundant `virtual` there (a same-signature
redeclaration is implicitly virtual) gives 37/37. All UI classes with a lineage definition now pass except 1 nested helper.
Breaking `ui` hooks drop from more than 40 per round to a short list (see Next); what remains looks like
data-member layout (UIPage::Pack/ApplyPacking/SelectChild), not vtable order.

## Tools
`tools/python/hook_libs.py` (per library), `hook_funcs.py` (function-level prefix bisect), `hook_try.py` (one run),
`hook_visual.py` (pixel oracle and baseline). Baseline: `hook_visual.py baseline --exe <exe> --cwd <dir>`.

## Next
- `ui` bisect after the vtable fix still ends HOPELESS (>40): data-member layout of UIPage/UIWidget/UICanvas.
- Headers edited here are vendored lineage files: record the 7 methods as `divergent` (target lacks them).

## R1 differential harness (first version)
`recomp/hooks/hook_main.cpp` (`SWGRECOMP_R1=1`) and `tools/python/r1_run.py --unit <path fragment>`.
In the live client process, for each hook-table entry the DLL calls the ORIGINAL function (unpatched) and the recompiled
one with identical register/stack state and identical memory buffers (`this` and pointer arguments point at copies), over
6 synthetic argument patterns, then compares EAX, buffer contents and pointer-normalized values (floats with 1e-4
relative tolerance: the target is x87, the recompile SSE). Return-value-only differences are reported as `retonly`
(void/bool functions leave garbage in EAX); memory differences are `mismatch`; faults are `inconclusive`.

Run, unit `sharedMath` (181 selected; `r1_run.py` now resumes past entries that kill the client): 136 MATCH, 32 MISMATCH,
2 RETONLY, 10 INCONCLUSIVE, 1 CRASHED (`CatmullRomSpline::getCatmullRomSplinePoint`).
Triage of WaveForm (0 match, 6 mismatch, 6 inconclusive): confirmed layout drift. Original `setInterpolationType` stores at
`this+4` and `setSampleType` at `this+8` (disassembly), but the recompiled class has `ControlPointList m_controlPointList`
first, so its members sit at +12/+16 under v143: the target's container member is 4 bytes, a v143 `std::` container is not.
This is plan risk 3 (compiler gap) hitting layout, not a logic error. Consequence: classes holding STL containers cannot be
hooked safely even when their code is correct; `hook_safety.py` should reject functions of classes with such members
(WaveForm is currently in the allow list and survives only because its hooks are rarely exercised at the login screen).
Mismatches worth a look first (memory side effects differ on every pattern):
`WaveForm::setInterpolationType`, `WaveForm::setSampleType`, `WaveForm::setValueMin/Max`, `Transform::roll_l`,
`Transform2d::yaw_l`. The WaveForm setters are plain member stores, so a mismatch there suggests the recompiled
`WaveForm` member layout differs from the target (the same class of problem as ui, risk 2). Trig mismatches may be
x87-vs-SSE precision beyond the 1e-4 tolerance. Not yet evidence for `verified`: synthetic arguments only, and the
mismatches are untriaged. Raw output stays in `build/r1_report.txt` (not committed).

Limits / next: guard each probe so one bad entry cannot kill the run (run entries in a child with a watchdog, or
resume past the last reported VA); triage the mismatches against disassembly; add real-input fixtures per unit.

### R1 triage queue (untriaged, in order of likelihood of being real)
- `Triangle3d::setCorner/getEdgeDir/getEdgeDir0/getEdgeSegment/getEdgeLine` (0x013EB410..0x013EB830): small struct-of-Vector
  accessors, so a mismatch most likely means member layout drift (check `Triangle3d` member order and padding first).
- `Quaternion::slerp`, `Quaternion::getTransformPreserveTranslation`, `Sphere::closestPointOnSphere`,
  `Sphere::approximateClosestPointOnSphere`: sqrt/normalize paths; check x87-vs-SSE precision against the 1e-4 tolerance first.
- `Transform::yaw_l/pitch_l/roll_l`: mostly `retonly` differences plus memory; trig precision is the first suspect.
These stay hooked (they pass the login gate); only classes with no R1 match are denied (`data/recomp/hook_deny_classes.txt`).

R1 follow-up: `Triangle3d::setCorner` source matches the original's first instructions (`i % 3`, 12-byte corners), so that
mismatch is not the index wrap. After treating NaN-vs-NaN as equal (random inputs make `calcNormal` produce NaNs), the
`sharedMath` run (using the older, wider allow list) gives 133 MATCH / 21 MISMATCH / 2 RETONLY / 4 INCONCLUSIVE / 19 CRASHED.
`Triangle3d` still shows 5 mismatches, so the cause is inside `calcNormal` (recompiled normalize/cross product) or a member-offset
difference after the corners. Next step: disassemble `Triangle3d::calcNormal` and compare member offsets.

Triangle3d root: the original `calcNormal` (0x013EBA00) calls 0x013EB690 (`getEdgeDir0`) and 0x013EB6C0, and `getEdgeDir0`/`getEdgeDir`
are themselves R1 mismatches, so the `setCorner`/`getEdgeSegment`/`getEdgeLine` mismatches are downstream. Compare the original
`getEdgeDir0` (0x013EB690) and `getEdgeDir` (0x013EB650) against `Triangle3d.cpp`: normalization of the edge vector is the first suspect.

Triangle3d conclusion (by inspection): original `getEdgeDir0` (0x013EB690) loads corner B and A via two calls and writes `B - A` through
a hidden struct-return pointer at `[ebp+8]`; the source is `getCornerB() - getCornerA()`: semantically equal. The R1 mismatches for
`Triangle3d` (and likely other struct-returning functions) are therefore probably a harness limitation, not a code error: the
first stack argument is a hidden return pointer and R1 only passes valid buffers on some patterns, and the `calcNormal` chain amplifies
x87/SSE differences. Harness fix to try: detect struct-returning candidates (`ret 4`/first-arg stores) and always pass a buffer for arg 0,
and compare the buffer, not EAX. Until then treat Vector/Triangle-returning mismatches as unconfirmed, not as bugs.

## R1 harness fix: shared buffer addresses (supersedes the mismatch triage above)
Root cause of the Triangle3d/Quaternion/Sphere/Transform "mismatches": original and recompiled calls received different
buffer addresses, so any function that uses a pointer value arithmetically (e.g. `i % 3` when a pointer lands in an int
argument) differed. Both calls now run on the same `this`/argument buffers (reset between calls). Rerun on `sharedMath`
(142 hooks in the current allow list): 126 MATCH, 9 RETONLY, 4 INCONCLUSIVE, 0 MISMATCH, 0 CRASHED.
So the earlier Triangle3d/Quaternion/Sphere/Transform findings were harness artifacts, not code errors.
The WaveForm layout finding (`this+4`/`+8` vs `+12`/`+16`) is from disassembly, independent of R1, and stands; WaveForm, WaveFormControlPoint(Iter),
PolySolver and Transform2d stay in `data/recomp/hook_deny_classes.txt` until re-run against the fixed harness.
Remaining: real-input fixtures per unit before any `verified` promotion; the 7 dropped `ui` virtuals and 2 `Notify` redeclarations are
kept in `src/` by decision (2026-12-08) are recorded in `data/recomp/header_divergences.csv` (they have no registry rows: the functions do not exist in the target).

## R1 over the whole allow list (2,946 hooks, synthetic inputs, shared buffers)
1,518 MATCH, 141 RETONLY, 885 INCONCLUSIVE (both sides fault on random pointers), 356 MISMATCH, 46 CRASHED (client killed; resumed past).
Mismatches concentrate in classes whose methods dereference nested pointers, vtables or globals from `this`
(CuiMediatorFactory 42, CuiMediator 13, CuiWidget3dObjectListViewer 12, Archive 12, TerrainGenerator 10, VehicleHoverDynamics 9, ...).
Random buffers make a fault in one side only (global-split, risk 1) indistinguishable from a logic error, so these are NOT
evidence of bugs and NOT evidence of correctness; they are a triage queue for real-input fixtures (live objects captured from a
running client). Nothing is promoted to `verified`. These hooks all pass the pixel gate and remain enabled.
Full report: `build/r1_report.txt` (not committed). Re-run: `python tools/python/r1_run.py --exe <exe> --cwd <game dir> --unit ""`.

## ui data-member layout: root cause (2026-12-08)
Target: `UIPage` own members start at `+0x104` (`GetChildrenRef` returns `[this+0x104]`, `ReleaseMouseLock` reads `[this+0x114]`,
matching the header's member order mObjects, mTabOrder, mScratchVector, keyboard focus, mouse lock). So target `sizeof(UIWidget)` = 0x104 (260).
Recompile (v143, `/d1reportSingleClassLayoutUIWidget`): `sizeof(UIWidget)` = 284, 24 bytes too large.
Cause: `UIBaseObject::mName` at `+8` is a 24-byte v143 `std::string`; in the target `IsName` reads `[this+8]` and `[this+0xC]` as
begin/end pointers (a 12-byte vector-like string). Same class of drift as WaveForm (risk 3, STL container size).
Consequence: every UI class shifts all members after `mName`, so any ui hook that touches a data member is wrong; this explains the
>40 member-touching culprits, while pure-vtable or non-member hooks pass.
Fix path (not done, large): give `UIBaseObject::mName` (and other UI string/vector members) a target-sized, layout-compatible type
(12-byte begin/end/cap), then re-run `vtable_names.py` plus a probe like `build/probe` comparing `sizeof` and member offsets against target accessors.
Probe recipe: compile a TU including UIPage.h/UIWidget.h with `cl /Zs /d1reportSingleClassLayout<Class>` and the vcxproj include dirs.

Quantified: target `UIBaseObject::GetParent` (0x010F5800) reads `[this+0x14]`, so `mParent` is at +0x14 and the target `mName` occupies +8..+0x14,
12 bytes (begin, end, cap), against 24 in the recompile (`mParent` at +32). That explains 12 of the 24 bytes of `UIWidget` drift; the other 12
are in further `UIWidget` members (candidates: `mTooltip`, `mLocalTooltip`, `mCallbacks`, `mPackSizes`/`mPackLocations` containers) to be pinned the same way
(`/d1reportSingleClassLayoutUIWidget` offsets vs target accessors). A fix needs a binary-compatible 12-byte string type, because original code and hooked code
share live objects; a shim with a different representation would corrupt mixed objects.

Constructor evidence (`UIWidget::UIWidget` 0x01105910, stores to this): after the base ctor call (0x010F2A00) the first member is at +0x1C
(recompile: +0x28, shift 12 = the `mName` string), members continue to +0x100, so target `sizeof(UIWidget)` = 0x104 as derived from UIPage.
The constructor also calls three library initializers (0x00424530, 0x00425460, 0x012EA770 twice) between +0x5C and +0x78: container members
whose target size is smaller than the v143 ones. The second 12 bytes of drift therefore sit in the member run between `mScale` and `mPackLocations`
(`mPackSizes`/`mPackLocations`, `mCallbacks`, tooltip strings), not in the scalar members. Next: disassemble 0x00424530/0x00425460/0x012EA770 to get the
container layouts (begin/end/cap pointers), then define target-sized types for `mName` and those members.

Correction after disassembling the three initializers: 0x00424530 stores one dword (a compressed-allocator/pair init), 0x00425460 is a 12-byte
vector constructor (`[0]=0,[4]=0`, pair at `+8`), 0x012EA770 is the allocator (operator new). A 12-byte vector is the SAME size as a v143 `std::vector`,
so those members are not the extra 12 bytes; the container hypothesis above is partly refuted. The second 12 bytes of UIWidget drift are still unlocated.
Next: dump the recompiled offsets (`build/probe/out.txt` layout) next to the constructor's store sequence member by member (the target stores are
at +0x1C..+0x58 scalars, +0x60 and +0x6C vectors, +0x74..+0x100 scalars) and find the first recompiled member whose offset minus the target offset changes from 12 to 24.

Member-by-member alignment (constructor stores vs recompiled offsets minus the 12-byte `mName` shift): scalar members `mOpacity` .. `mDragGoodCursor`
line up exactly (target +0x1C..+0x5C). The first divergence is `mCallbacks`: the recompile declares `EventCallbackList * mCallbacks` (a 4-byte pointer, header
line 586) while the target constructor runs the 12-byte vector constructor (0x00425460) on a member in the +0x60..+0x78 run, i.e. the target holds the
callback vector BY VALUE. That accounts for +8 of the second 12 bytes; the remaining 4 are still unlocated (candidates: `mTooltipStyle`/`mLocalTooltip` run, `mPackSizes[2]`/`mPackLocations[2]` arrays).
Confidence: medium (inferred from the constructor's call order; the exact member offset of the vector is not yet read from an accessor).
Fix for this member: change `mCallbacks` to `EventCallbackList` by value (12-byte vector), then re-run the layout probe to see whether `mAttributeBits` lands at +0x78.

RETRACTION of the `mCallbacks` by-value claim: the constructor sequence is `call operator new (0x012EA770)`, `store [this+0x68]`, then the 12-byte vector
ctor (0x00425460) on the new memory, i.e. `member = new Vector` (a POINTER at +0x68 to a heap vector), the same shape as the lineage
`mCallbacks = new EventCallbackList`, except that the lineage constructs it lazily (initialised to 0) and the target eagerly. So the target member at +0x68 is
a 4-byte pointer; `mCallbacks` is NOT shown to be by-value. No `src/` change was made. The unexplained 12 extra bytes of `UIWidget` drift remain unlocated, and the
member-by-member alignment above is valid only through +0x5C. Next: continue the alignment from +0x60 using the constructor's remaining stores
(+0x74,+0x78,+0x7c,+0x80..+0x100) against the recompiled offsets (`build/probe/out.txt`), reading each member's type from the header.

Alignment from +0x60 (constructor stores, 2026-12-08): the target has two INLINE 12-byte string members at +0x5C and +0x68 (each constructed by the 12-byte
vector ctor, then a 0x10-byte heap buffer from operator new). The recompiled run for the same range (`mDragGoodCursor` .. `mAttributeBits`, offsets minus the 12-byte
`mName` shift) is also 24 bytes (six 4-byte members), so there is NO size drift in +0x5C..+0x73; the member TYPES differ (the two strings are inline in the target),
which matters for hooks even though offsets agree. Real drift: (a) target +0x74..+0x8F is 28 bytes (dwords at +0x74,+0x78, a function-pointer-like
constant 0x421105 at +0x7C, more at +0x80..+0x8C) against 16 bytes (`mPackSizes[2]`, `mPackLocations[2]`) in the recompile; (b) the recompile ends at 0x110 (after the
`mName` shift) against the target's 0x104, so the recompile is 12 bytes larger in the tail (+0x98..+0x100: scroll/user-modification points and rects, `mDeformer`, `mTooltipCallback`, bitfield members).
Net: the mismatch is two opposite-sign regions, which is why per-member offset checks against single accessors never converged. Next: type each target store in
+0x74..+0x100 (UIPoint = 8 bytes, UIRect = 16) against the header order. Not a `src/` change yet.

UIWidget drift, full accounting (2026-12-08, constructor 0x01105910; recompiled 284 vs target 260 bytes = 24):
1. `mName` (UIBaseObject +8): +12 recompiled-larger (24-byte v143 std::string vs the target's 12-byte vector-like).
2. +0x5C..+0x7F (target): two inline 12-byte string members (+0x5C, +0x68) plus three dwords (+0x74, +0x78, +0x7C = constant 0x421105) before the packing arrays at +0x80..+0x8F
   (four pointer slots written after the object is built). The recompile has pointer members (`mTooltip`, `mLocalTooltip`, ...) and `mAttributeBits` here:
   target is 12 bytes LARGER than the recompile in this region (-12 toward the 24 total).
3. Tail: target ends `+0xF0/+0xF4` (dwords = 1), `+0xF8/+0xFC` (dwords = 0), `+0x100` (one flags byte); the recompile continues with `mDepthOverride` (bit),
   `mDepth`, `mAutoRegister` (bit), `mPalShade`, `mLockDiagonal` (bit), `mResizeInset`, three more bits: 20 bytes (+24 with padding) against the target's 5-12.
   These look like members the lineage header gained AFTER the pre-CU build (depth override, palette shade, auto-register, lock-diagonal, resize inset);
   the target has no such members, so they are the +24.
Check: +12 (mName) -12 (region 2) +24 (tail) = +24. Fix plan, in order: (i) delete the post-pre-CU members from `UIWidget.h` (tail) and the code that uses them;
(ii) change `mTooltip`/`mLocalTooltip` to inline 12-byte string members; (iii) give `mName` a 12-byte target-compatible string. Each step is verifiable with the probe
(`sizeof(UIWidget)` must reach 260 and `mDepthOverride`-style members must be gone).

Caveat on fix step (i): do NOT delete the tail members blindly. `mResizeInset`, `mLockDiagonal`, `mPalShade`, `mDepth*`, `mAutoRegister` are used across `UIWidget.cpp`
(hit-testing at 1707-1758, property get/set at 3341-3450, copy at 4288). The target tail stores (+0xF0/+0xF4 = 1, +0xF8/+0xFC = 0, +0x100 byte) are consistent with
a smaller set of those members (e.g. two floats/ints defaulting to 1 plus a flags byte), so which ones exist in the target is undetermined. Resolve per member first:
find a target function that reads each property name string (`"LockDiagonal"`, `"ResizeInset"`, `"PalShade"`, `"AutoRegister"`, `"Depth"`) in its property table
(UIWidget::GetPropertyNames / GetProperty) and see whether it exists; a member absent from the target property table is a post-pre-CU addition.

Evidence for fix step (i) (string search of the target image, NUL-delimited narrow strings): present as controls: `Opacity` (1), `BackgroundTint` (1).
ABSENT from the target: `LockDiagonal`, `ResizeInset`, `PalShade`, `AutoRegister`, `DepthOverride`, `Depth`, `NotModifyingUseDefaultCursor`, `ForwardMoveToParent`,
`AcceptsMoveFromChildren`. The target `UIWidget` therefore has no property for any of these nine members: they are post-pre-CU lineage additions.
Removal list for `UIWidget.h`/`.cpp` (members, accessors, property-table entries, copy in 4288, and users in 680, 1413, 1707-1758, 4150, 4165), then re-run the layout probe;
expected result: `sizeof(UIWidget)` drops by 20+ bytes toward 260 together with the `mName` and inline-string steps. Not applied yet: the edit touches about 40 sites
and other UI classes may call the accessors (`GetLockDiagonal`, `GetResizeInset`, ...), so it needs its own build-and-gate cycle.

CORRECTION to the previous entry (2026-12-08): absence of a property-name string proves only that the member has no UI-file property, NOT that the member is absent.
All nine members are also driven from code: `SwgCuiLfg` (SetPalShade), `SwgCuiGroundRadar` (SetLockDiagonal, SetResizeInset), `SwgCuiButtonBar` (SetNotModifyingUseDefaultCursor),
`SwgCuiLockableMediator` (SetAcceptsMoveFromChildren), `SwgCuiAllTargets` (SetDepthOverride/SetDepth), `UIRenderHelper` (GetPalShade), `UIPage` (GetDepthOverride/GetDepth),
`CuiMediator` (GetAutoRegister). The 24-byte tail is therefore still unexplained: either some of these members exist in the target under other property names, or the tail
differs for another reason (bitfield packing: the recompile pads each `bool : 1` separated by a non-bit member into its own 4-byte unit, MSVC-version dependent).
Better lead than deletion: MSVC bitfield allocation. Re-declare the tail bools adjacent (all `bool x : 1` together in one run) and re-measure `sizeof(UIWidget)`; the
target stores only a dword at +0xFC and one flags byte at +0x100 for them. No `src/` change was made.

Experiment (2026-12-08, reverted): regrouping the `UIWidget` tail bitfields (floats first, `bool : 1` run together, `mResizeInset` last) reduced `sizeof(UIWidget)`
284 -> 276, but the 2,946-hook gate then FAILED (access violation at 0x00B53EE5 under the `ui` call chain, access=0x40024404): hooked non-`ui` code
(clientUserInterface, swgClientUserInterface) reads `UIWidget` members at recompiled offsets while the original `ui` code runs on target offsets, and a partial
layout move shifts members that happened to line up before. Conclusion: the `UIWidget` layout must be made fully target-exact in ONE change (all three terms:
mName, inline strings, tail), not stepwise; an intermediate layout is worse than the current one. Tail-only changes are not independently testable with this gate.

## Login-flow gate against a local Core3 server (2026-12-08)
Setup: `docs/dev-server-core3-docker.md`. The client needs no mouse for scripted login: `[ClientDirectInput] useMouse=0` (machine had no DirectInput mouse; see that doc).
New gate `tools/python/hook_login_gate.py`: scripted login (`autoConnectToLoginServer=1 loginClientID/Password`), pass = the "Select a Galaxy" screen (mean brightness of the
centre region 87 vs 12 for the stalled login dialog). Unhooked client: PASS (Core3 listed Online). Hooked (2,946): FAIL, stuck on "connection to the Login Server is now open".
The old gate (login dialog only) passed these hooks, so it was blind to the post-login flow.
Bisect (area prefix, then function prefix, repeated; scripts in `build/hooks`, not committed) found 6 culprits, all UI code on the login path:
`CuiMediator::setOrRemoveState`, `CuiMediator::setIsUpdating`, `CuiWidget3dObjectListViewer::setCameraYaw`, `StdioFile::close`,
`SwgCuiClusterSelection::clearPerformancePages`, `SwgCuiLoginScreen::onAvatarListChanged`. Removed from `hook_allow.txt` and added to `hook_denylist.csv`.
Result: **2,940 hooks pass both gates** (login dialog pixel gate, and login to the galaxy list on Core3).
Pattern: culprits are UI classes touching `UIWidget`/`UIPage` members or small `std::` containers, consistent with the layout drift above.
Not yet reached: character creation/select and zone-in. They need UI interaction; with no mouse available they need a keyboard path or a pre-created
character (Core3 keeps characters in its object database, not SQL), so this is the next work item for the gameplay gate.

Beyond the galaxy list (2026-12-08): the client advances by itself to avatar creation (one galaxy). 1 of 7 hooked runs crashed there:
`C0000005 eip=0000656C` (call through a garbage pointer) called from `SwgCuiAvatarCreation::createPlayerModel` (0x00BED140, not hooked) <- `loadAllPlayerModels` <- `performActivate`
<- `CuiMediator::activate` <- `SwgCuiClusterSelection::update`. The other 6 hooked runs (60-110 s) and the unhooked runs stayed up with no crash.
A hooked callee on that path (object or appearance creation) most likely hands back an object with a wrong layout intermittently (uninitialised or racy member).
`hook_login_gate.py --crash-oracle` (alive and no `CRASH code` in `swgrecomp.log`) is the oracle for bisecting it if it recurs; `build/hooks/bisect_crash.py` (not committed) runs the function bisect with it.
Character creation itself still needs UI input; `build/hooks/keys.py` (not committed) sends keyboard input to the client window for a keyboard-only path.

Avatar-creation transition (2026-12-08): pressing Enter on the galaxy list (`hook_login_gate.py --crash-oracle --advance`) advances to avatar creation.
Unhooked client: survives. Hooked (2,940): crashes deterministically, `C0000005 eip=0000656C` in `SwgCuiAvatarCreation::createPlayerModel`
(so the earlier "intermittent" crash was this transition firing once; the other runs never advanced). A first function-level bisect of this was INVALID:
the DLL treats an empty allow file as "hook everything", so probes with an empty hook set were not zero-hook probes and it kept reporting its first
candidate (`SetupSharedCompression::Data::Data`) as culprit. Treat that name as unproven. Fixed in the gate (an empty set now uses `SWGRECOMP_RANGE=0-0`).
Next: redo the bisect with the fixed gate (about 17 min per culprit), expecting object/appearance creation hooks (clientObject, sharedObject, clientAnimation).
Also still open: character creation itself (keyboard or mouse input), the `ui` all-at-once layout change, and real-input fixtures.

Avatar-creation transition: RESOLVED for the current set (2026-12-08). The earlier bisect results were artifacts of TWO oracle bugs (an empty allow file hooks everything;
`swgrecomp.log` kept stale `CRASH` lines so every probe after the first crash failed). With both fixed in `hook_login_gate.py` (it now clears the log and launches
with no hook environment for an empty set), the function bisect found 4 culprits: `SkillObject::getStatisticModifiers`, `TextureRendererShaderPrimitive::getPosition_w`,
`TextureRendererShaderPrimitive::getDepthSquaredSortKey`, `TextureRendererShaderPrimitive::prepareToDraw` (the last three are virtual-interface methods with layout drift).
Removed from `hook_allow.txt`, added to `hook_denylist.csv`. **2,936 hooks pass all three gates**: login dialog pixels, login to the galaxy list, and Enter-to-avatar-creation without a crash.
Earlier names reported from the invalid runs (`SetupSharedCompression::Data::Data`) are not culprits and stay hooked.
Still not reached: character creation (needs UI input), zone-in.

Keyboard path (2026-12-08, `build/hooks/keys.py`, not committed; `keybd_event` into the foreground client): a single Enter on the galaxy list did NOT advance in the latest hooked run
(2,936 hooks, no crash, client alive on "Select a Galaxy" after 14 s), although the `--advance` gate runs earlier advanced into avatar creation (crashing the then-larger hook set).
Keyboard-only navigation is therefore unreliable here: the list row likely needs selection first (Down/Space) and the client reads the keyboard via DirectInput, which is
foreground- and timing-sensitive. Mouse input is not possible (`useMouse=0`, no DirectInput mouse). Character creation and zone-in therefore need either a mouse device (set `useMouse=1`)
or a verified keyboard sequence (try Down, Space/Enter, then Tab-cycling the NEXT button); neither is done.

Keyboard probe 2 (2026-12-08): the sequence Down, Space, Tab, Enter, then Enter, sent with `keybd_event` after `SetForegroundWindow`, left the galaxy list unchanged
(no crash, client alive). Synthetic keystrokes are not reaching the client's DirectInput keyboard device in this session (likely not foreground-active, or the injected events
are not seen by DirectInput). So the earlier `--advance` crashes were NOT caused by Enter navigation; treat that oracle's "advance" as unverified and its crash as a
timing-triggered transition (the client auto-advances on some runs). Next: use a real input path (attach a mouse and set `useMouse=1`, or inject via a DirectInput shim in the hook DLL),
then drive character creation and zone-in. Until then character creation, zone-in, the all-at-once `UIWidget` layout change and live-object fixtures remain open.

CORRECTION (2026-12-08, later): keystrokes DO reach the client when sent with `SendInput` scan codes (`KEYEVENTF_SCANCODE`); `keybd_event` virtual-key events do not. With `SendInput`,
one Enter on the galaxy list advances to avatar creation, and the hooked client (2,936 hooks) CRASHES there: `C0000005 eip=0000656C` in `SwgCuiAvatarCreation::createPlayerModel`
(ret chain 00BED1DD, 00BECFEA, 00BEC891, 009C0A3A, 00884122, 013BB980, 00C7B81F). So the "avatar-creation transition: RESOLVED" entry above is WRONG: its `--advance` Enter
never arrived, the four removed hooks (`SkillObject::getStatisticModifiers`, `TextureRendererShaderPrimitive::getPosition_w/getDepthSquaredSortKey/prepareToDraw`) were not shown to be culprits,
and the crash persists. `hook_login_gate.py --advance` now uses `SendInput`; the bisect must be re-run with it (about 17 min per culprit). Unhooked behaviour on the same Enter is
not yet re-measured with the working input path. Keyboard navigation is now a viable route for character creation once this crash is cleared.

## Avatar-creation transition gate (2026-12-08)

**Superseded.** The PASS below is not valid: the single Enter never reached the galaxy
list. See `2026-12-25-hook-vtable-slot-shift.md`.

`hook_login_gate.py --crash-oracle --advance` sends one Enter (`SendInput`
scan codes) on the galaxy list and fails if the client dies. Against local
Core3 the hooked client crashed in `SwgCuiAvatarCreation::createPlayerModel`
(`C0000005 eip=0000656C`). A prefix bisect over the allow list, repeated
until the gate passed, found three culprits:

| VA | Function |
|---|---|
| `0x00A94A60` | `Iff::seekWithinChunk` |
| `0x00A99E20` | `TreeFile::SearchTOC::getPathName` |
| `0x0086B180` | `TextureRendererShaderPrimitive::draw` |

They are removed from `hook_allow.txt` and added to `hook_denylist.csv`. The
four hooks that an earlier keybd_event-based run suspected (`012AF210`,
`0086B0E0`, `0086B100`, `0086B170`) were re-tested and are not culprits
Their earlier denylist rows are removed and they are back in the allow list.

Result with 2,937 hooks: galaxy-list gate PASS (brightness 87.3),
`--crash-oracle --advance` PASS (client alive after the transition),
`hook_try.py` PASS. The unhooked behaviour on the same Enter was not measured.
The root causes of the three hooks are not analysed; they are removed, not fixed.
