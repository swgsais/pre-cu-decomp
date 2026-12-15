# Registry-fix pass — 5 D8a misattributed rows (2026-12-06, session 3)

Date: 2026-12-06
Scope: the 5 registry misattributions recorded in
`docs/HANDOFF-d8a-2026-12-06-session2.md` §2 (and the session summary).
Bodies are correct; the registry NAME was wrong. This pass re-attributes them.
It does **not** promote anything (all 5 stay `named`), per the handoff.

## Why now

The handoff deferred these to "a separate registry-fix pass" and said "do not
apply mid-reconciliation". D8a reconciliation is complete (dead end), so the
pass is unblocked. Baseline before the change: `symbols.py check` =
161123 rows, 0 errors; branch `main` at `8735d09`, in sync with `origin/main`.

## Method

For each VA: read the decompiled body
(`<decomp-vault>/decompiled/<4hex>/<va>.c`), compare it to the lineage
source, and check whether the code hash is shared (generic template/helper
instantiation). Re-attribution follows the two conventions already used in the
registry:

- **Specific-name correction** — evidence
  `body-review;correction:wrong-function;was:<OLD>[;runtime]`, confidence
  `strong`. (377 existing rows use this pattern; sibling `0x011FB170` is the
  exact precedent for `0x011FB0E0`.)
- **Generic code-group helper** — name `pc_<area>_<role>_<VA>`, area `misc`,
  evidence `code-group:<rep>;members=N;untriaged`, confidence `tentative`.
  (Per `tools/python/code_group_names.py` and
  `data/crosswalk/code_group_roles.csv`.)

Each old wrong name was also recorded in `data/crosswalk/rejected_names.csv`
as `body-review:wrong-function`, so automatic passes cannot re-set it
(mirrors the sibling `0x011FB170` fix).

## The 5 fixes

| VA | old (wrong) name | new name | basis |
|---|---|---|---|
| 0x011FB0E0 | ShipComponentAttachmentManagerNamespace::AttachmentKey::AttachmentKey | `_STL::_Rb_tree::_M_find` | body is an rb-tree find/lower_bound walk over a 3×uint key; code hash `4686825b…` is identical to sibling 0x011FB170, already corrected to `_M_find` |
| 0x0120B120 | PlayerCreationManagerNamespace::ProfessionInfo::getEqVector | `PlayerCreationManagerNamespace::getProfessionInfo` | body scans `s_profVector` with `_stricmp` and returns `&pair.second` (`elem+3`); matches the free function `getProfessionInfo` (PlayerCreationManager.cpp:172), not the `getEqVector` member (inlined into getDefaults 0x0120C1E0) |
| 0x005313B0 | Nebula::getAmbientSound | `pc_misc_copy_member0_from_ptr_005313B0` | body is `this[0] = *arg`; code hash `449ba8ad…` shared by 265 fns; `code_group_roles.csv` rep 0x00403260 = "generic body: this[0] = *arg". `getAmbientSound` is header-inline (Nebula.h:159), inlined away |
| 0x00501660 | LocalizedString::getNumLines | `pc_misc_get_member0_to_out_00501660` | body is `*out = this[0]` (`ret 4`); code hash `f335457b…` shared by 308 fns; rep 0x00413850 = "generic body: *out = this[0]". `getNumLines` returns `m_numLines` (offset 24), not offset 0 |
| 0x0129D8E0 | BaseClass::BaseClass | `MultiListHandle::MultiListHandle` | body stores `&MultiListHandle::vftable` + color/object/head/tail; sits immediately before the MultiListHandle deleting-destructor (0x0129D910) in TU layout; ctor is MultiList.cpp:14. `BaseClass() {}` is empty (BaseClass.h:15) |

Caller counts in the old evidence were also stale/noise: registry said
`callers=1` for 0x005313B0 (actual 2) and `callers=5` for 0x00501660 (actual
10), consistent with the handoff's "call-graph attribution is noise".

## Resulting registry rows

```
0x011FB0E0,_STL::_Rb_tree::_M_find,named,,,external/3rd/library/stlport453/stlport/stl/_tree.h:466,body-review;correction:wrong-function;was:ShipComponentAttachmentManagerNamespace::AttachmentKey::AttachmentKey;runtime,strong
0x0120B120,PlayerCreationManagerNamespace::getProfessionInfo,named,,,engine/shared/library/sharedGame/src/shared/core/PlayerCreationManager.cpp:172,body-review;correction:wrong-function;was:PlayerCreationManagerNamespace::ProfessionInfo::getEqVector,strong
0x005313B0,pc_misc_copy_member0_from_ptr_005313B0,named,misc,,,code-group:0x00403260;members=265;untriaged,tentative
0x00501660,pc_misc_get_member0_to_out_00501660,named,misc,,,code-group:0x00413850;members=308;untriaged,tentative
0x0129D8E0,MultiListHandle::MultiListHandle,named,,,engine/shared/library/sharedCollision/src/shared/core/MultiList.cpp:14,body-review;correction:wrong-function;was:BaseClass::BaseClass,strong
```

`rejected_names.csv` gained 5 rows (496 → 501), one per old wrong name.

## Verification

- `symbols.py check` → **161123 rows, 0 errors** (row count unchanged; only 5
  lines differ from the pre-change backup).
- New duplicate-name note is expected and benign: `_STL::_Rb_tree::_M_find` is
  now 4 rows (0x00BD1290, 0x011FB0E0, 0x011FB170, 0x012E69B0) — identical-code
  instantiations, same as the pre-existing pattern.
- The 5 VAs are **not referenced in `data/recomp/`** (they are `named` rows with
  no `unit`), and no reconstruction status changed, so the recomp plan is
  unaffected — no `recomp_plan.py` regen needed.
- `data/status.json` is a tracked derived artifact and was already stale before
  this change (`registryRows: 161122` vs the actual 161123). Its `byEvidence`
  counts will shift slightly (3 rows callgraph-lineage→body-review, 2
  callgraph-lineage→code-group). Left for the P0.1 data-hygiene regen.

## Not addressed (out of scope for this pass)

- The handoff §3 UNVERIFIABLE leftovers — PositionVertexIndexer ×5
  (0x00ABE0B0/0x00ABE170/0x00ABE3A0/0x00ABE640/0x00ABE740) and
  0x00B1BA00 (MessageQueueSpatialChatArchive::get) — are a separate
  container-type / VA-mapping investigation, not name re-attribution.
- The blocked items (sharedInputMap, sharedMemoryManager/OsNewDel, SseMath)
  still need a user decision.
- The 5990-row unassigned-unit backlog (handoff §4) is a separate
  unit-assignment task.