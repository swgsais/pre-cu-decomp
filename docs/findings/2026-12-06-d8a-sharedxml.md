# D8a sharedXml reconciliation — 2026-12-06

## Scope

sharedXml area: 32 actionable rows (all `named`) across 4 lineage files —
XmlTreeNode.cpp 19, SetupSharedXml.cpp 6, XmlTreeDocumentList.cpp 4,
XmlTreeDocument.cpp 3. PREFIX `engine/shared/library/sharedXml/`. All 4
files seeded raw from the working lineage; 0 unresolved relative includes.

## Method

Proven D8a workflow: 2 subagent batches (13 + 19 fns), body-review of
decompiled targets against `src/engine/shared/library/sharedXml/src/shared/*`.
32/32 VAs covered exactly once.

## Result

| | count |
|---|---|
| worklist | 32 |
| **promoted (MATCH)** | **29** |
| DIVERGENT | 3 |

`recomp_plan.py` regenerated; `symbols.py check` → **161123 rows, 0 errors**.

## Divergences (3 rows)

All three stem from the target being built from a source revision that
predates two features present in BOTH pristine and working lineage:

1. **0x012E61E0 `XmlTreeDocument::XmlTreeDocument`** and **0x012E6180
   `XmlTreeDocument::release`** — the target's `XmlTreeDocument` has NO
   `m_track` member (both sources declare `bool m_track`, XmlTreeDocument.h:62,
   init `m_track(true)`/`m_track(false)`, and `release()` guards
   `if(m_track)` before `stopTracking`). Three independent signals: ctor
   stores only m_xmlDocument(0x10)+m_referenceCount(0x14), no store to 0x18;
   release calls stopTracking unconditionally; fetch allocates
   `operator new(0x18)` = sizeof WITHOUT m_track (with it, 0x1C). Not drift
   (target matches neither source).
2. **0x012E7100 `XmlTreeNode::getTextValue`** — target (32 bytes) is only
   `isText()` + return `m_treeNode->content` (+0x28) or NULL; missing the
   `if(!isText()) node = node.getChildNodeNamed("text")` fallback branch
   present in BOTH sources (lineage line 348). Not drift.

## Notable confirmations

- `fetch` (0x012E63D0) and `stopTracking` logic itself still match lineage —
  promoted despite the m_track skew elsewhere.
- XmlTreeNode type checks (XML_ELEMENT_NODE=1, ATTRIBUTE=2, TEXT=3),
  assertIsElement preserves the source's own 1-arg format bug,
  getElementAttributeValueNode `_stricmp` on properties@+0x2C — all match.
- AsBool/AsFloat/AsInt/AsString conversions match (sscanf "%f"/"%d",
  scanCount==1, optional-gated Fatals).
- SetupSharedXml: xmlCleanupParser inlined, xmlMemSetup, InstallTimer +
  ExitChain — match.

## Verification

- 32/32 VAs covered; 29 promoted, 0 missing unit files.
- `symbols.py check` → 161123 rows, 0 errors.