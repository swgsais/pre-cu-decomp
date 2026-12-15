# D8a localization reconciliation — 2026-12-06

## Scope

localization area: 32 actionable rows (all `named`) across 5 lineage files —
LocalizationManager.cpp 16, LocalizedString.cpp 11, LocalizedString.h 2,
LocalizedStringTable.cpp 1, StringId.h 2. PREFIX
`external/ours/library/localization/`. 2 files seeded raw from the working
lineage; 3 already tracked. 0 unresolved relative includes. 32 area==
localization named rows have EMPTY lineage (binary-only) — not reconcilable.

## Method

Proven D8a workflow: 2 subagent batches (16 + 16 fns), body-review of
decompiled targets against
`src/external/ours/library/localization/src/shared/*`. 32/32 VAs covered
exactly once.

## Result

| | count |
|---|---|
| worklist | 32 |
| **promoted (MATCH)** | **27** |
| DIVERGENT | 4 |
| UNVERIFIABLE | 1 |

`recomp_plan.py` regenerated; `symbols.py check` → **161123 rows, 0 errors**.

## Divergences (4 rows) — all LocalizationManager.cpp

Pristine byte-identical to working lineage for this file → none are drift.

1. **0x0118CF10 `createBadStringRepresentation`** — target missing the
   `if (s_displayStringIdInfo) value += s_debugDisplayColor;` guard (lineage
   line 46-49, present identically in pristine). Underscore→space loop and
   `toupper(value[0])` match.
2. **0x0118D060 `LocalizationManager::LocalizationManager`** — source does
   `s_englishLocale.compare(m_localeName)==0 || m_localeName.compare("none")==0`
   (two compares); target calls FUN_0118E910 (plain lexicographic compare)
   once — the "none" locale branch is missing.
3. **0x0118DC40 `fetchStringTable(name, forceUseEnglish)`** — source resets
   `forceUseEnglish=false` when `m_usingEnglishLocale`, then selects
   map/prefix from the reset value; target uses the ORIGINAL forceUseEnglish
   for both selections. Differs for the (force=1, englishLocale=1) case.
4. **0x0118E1D0 `purgeUnusedStringTables`** — source does
   `iter = m_stringTableMap.begin(); continue;` after each erase
   (restart-from-begin); target saves the successor and continues from it
   (erase-and-continue). Same final state, different iteration logic.
   (garbageCollectUnused 0x0118DFD0 correctly matches its `erase(iter++)`.)

## UNVERIFIABLE (1 row) — registry mislabel

- **0x00501660 `LocalizedString::getNumLines`** (LocalizedString.h:132,
  evidence callgraph-lineage;callers=5, confidence tentative) — raw
  disassembly: `mov (%ecx),%ecx; mov 0x8(%ebp),%eax; mov %ecx,(%eax); ret $4`
  writes offset 0 of the object into a caller-supplied out-pointer and
  returns void. That is NOT `getNumLines` (`return m_numLines;`, offset 24)
  under any calling convention. The neighborhood (0x00501670, 0x00501690
  byte-identical twin, 0x00501340 rbtree find) holds STL/template
  instantiations. The "callers=5" attribution is call-graph noise. The row
  should be un-named/re-assigned; the real out-of-line getNumLines likely
  doesn't exist (header-inline, inlined at call sites).

## Notable confirmations

- LocalizedString full lifecycle matches: generateCrc (init 0xFFFFFFFF,
  crctable loop), all 4 ctors, dtor, operator=, operator==, load_0000
  (2-arg ctor) / load_0001 (3-arg ctor with crcSource), resetLineCounts
  (find '\n' loop), buildCrc (generateCrc(m_str, len*2)), getStringLine
  (guards + substr per lineStarts).
- getValidString reserve(38) = "26 alphabet + 10 digits + '_' + '+'".
- StringId operator==/operator< (self-check, m_table/m_text lexicographic,
  textIndex tiebreak) match.
- LocalizationManager getManager() resolves via hash-map operator[]/find
  (FUN_0118E9E0); releaseStringTable sequential map1/map2 branches are
  decompiler control-flow linearization — core logic matches.

## Verification

- 32/32 VAs covered; 27 promoted, 0 missing unit files.
- `symbols.py check` → 161123 rows, 0 errors.