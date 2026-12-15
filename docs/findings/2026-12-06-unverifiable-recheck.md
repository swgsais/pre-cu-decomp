# UNVERIFIABLE-leftovers re-check — PositionVertexIndexer ×5 + SpatialChat get/put (2026-12-06, session 3)

Date: 2026-12-06
Scope: the six rows `docs/HANDOFF-d8a-2026-12-06-session2.md` §3 flagged as
"UNVERIFIABLE leftovers worth revisiting" — PositionVertexIndexer.cpp ×5
(sharedMath) and `MessageQueueSpatialChatArchive::get` 0x00B1BA00
(sharedNetworkMessages). The handoff asked to "re-check container type / VA
mapping before any verdict."

Verdict: all six are **genuine version skew** — the target binary was built
from source revisions that differ from BOTH lineage trees. The VA mapping is
correct (names stand); the bodies do not agree with the lineage source, so the
`source-matched` status (which requires signature + control-flow agreement,
docs/function-status.md) does not hold. All seven rows (the six plus
`::put`, see below) were demoted `source-matched` → `divergent`. Nothing was
promoted; no names changed.

## 1. PositionVertexIndexer ×5 (sharedMath)

Rows: 0x00ABE0B0 (ctor), 0x00ABE170 (dtor), 0x00ABE3A0 (addVertex),
0x00ABE640 (clear), 0x00ABE740 (getVertices).

### VA mapping is CORRECT

The sole caller of the ctor / addVertex / getVertices is
`ShaderPrimitiveSetTemplate::LocalShaderPrimitiveTemplate::collisionSplit`
(0x0076FC20, clientGraphics, reconstructed). Its lineage source constructs a
`PositionVertexIndexer` on the stack, loops `vertexIndexer.addVertex(position)`,
then swaps `vertexIndexer.getVertices()` into an `IndexedTriangleList`. The
decompiled 0x0076FC20 matches: `FUN_00abe0b0()` (ctor), a loop calling
`FUN_00abe3a0(&vertex)` (addVertex), `FUN_00abe740()` (getVertices) whose
result is swapped into the IndexedTriangleList, and `FUN_00abe170()` (dtor).
So these VAs are PositionVertexIndexer methods — the handoff's "VA mapping
unreliable" hypothesis is ruled out.

### The target is an OLDER PositionVertexIndexer (version skew)

The decompiled bodies disagree with both lineages
(pristine `std::hash_multimap<uint32,int>`, working
`std::unordered_multimap<uint32,int>`) on every structural point:

- **Object layout.** The ctor (0x00ABE0B0) writes three members — `*this = 0`
  (offset 0), a 12-byte zero-init vector at offset 4, and a 12-byte map object
  at offset 8 — and collisionSplit zero-inits three words before the call. The
  lineage class has only two members (`VectorVector* m_vertices`,
  `VertexIndexMap* m_indexMap`, 8 bytes). The target has an extra member at
  offset 0.
- **Offset 0 is a float tolerance.** addVertex (0x00ABE3A0) compares
  `dx²+dy²+dz² <= *this` (offset 0 read as float) and returns an existing
  index on a match — tolerance-based vertex merging. The lineage addVertex has
  no tolerance; it is exact CRC dedup.
- **Key computation.** addVertex derives the map key via `_ftol()/2`, not
  `Crc::calculate(&vertex, sizeof(vertex))` (lineage). No Crc::calculate call
  appears in the body.
- **Map value type.** clear (0x00ABE640) walks the rb-tree and destroys a
  `vector<int>` at node+0x14 for each node, then erases the 24-byte nodes;
  addVertex push_back's an int index into the node's vector. The lineage map
  value is `int`, not a vector.
- **0x00ABE740 is not getVertices.** It allocates a fresh 12-byte vector,
  installs it at offset 4, calls clear, and returns the OLD vector pointer —
  a detach/release. collisionSplit then swaps that pointer's contents into the
  IndexedTriangleList and deletes it. The lineage `getVertices()` returns
  `*m_vertices` by reference (no allocation, no delete). The handoff's
  "replace-and-return-old routine, not the registered getVertices" is
  confirmed. (The registered name is kept — it still identifies the class and
  the vertex-retrieval role; the true old-API name is unknown without the
  older source.)

### Side-finding: the 3 already-`reconstructed` PVI methods are layout-skewed

reserve 0x00ABE250, getNumberOfVertices 0x00ABE620 and getVertex 0x00ABE710
were promoted to `reconstructed` in an earlier session (`body-review;
match-strong`). Their *logic* is version-invariant, but the re-check shows
they do **not** match the target's memory layout:

- Target getNumberOfVertices (0x00ABE620) computes
  `(*(this+4))[1] - **(this+4)) / 12` — it reads the `m_vertices` pointer from
  **offset 4**.
- The seeded unit header `src/.../PositionVertexIndexer.h` declares
  `VectorVector* m_vertices` as the **first** member (offset 0) with no leading
  float member, so the reconstructed code reads `m_vertices` from offset 0.

The target's offset 0 is the float tolerance (set to 0 by the ctor, read as a
float by addVertex); the target's real `m_vertices` is at offset 4. So the
reconstructed one-liners would dereference the tolerance word as a pointer.
The `reconstructed` status is still technically true (the source exists and
compiles), but the `match-strong` body-review claim does not hold, and the
whole `PositionVertexIndexer.cpp` unit is built against the wrong layout.

**These three rows were left untouched** (they are outside the §3 UNVERIFIABLE
list and were a prior session's verdict). Flagged here as a follow-up: the
`PositionVertexIndexer.cpp` unit needs re-reconstruction from the binary
against the older layout, and the three `match-strong` evidence tags should be
re-examined. This is the same root cause as the five demotions above.

## 2. MessageQueueSpatialChatArchive get/put (sharedNetworkMessages)

Rows: 0x00B1BA00 (get), 0x00B1BC40 (put).

The handoff listed only `get` ("too mangled to verify"), but the session-1
findings doc `2026-12-05-d8a-sharednetworkmessages.md` had already flagged
**both** get and put as genuine version skew — the registry status was simply
never updated. This re-check confirms both and demotes both.

- **get (0x00B1BA00).** Reads sourceId/targetId (two NetworkId reads), text,
  then the scalar block as **2/2/2/1/1 bytes**, then oob/sourceName, and
  constructs `MessageQueueSpatialChat` with 10 args. The lineage reads
  `flags(uint32)/volume(2)/chatType(2)/moodType(2)/language(1)` — i.e. a 4-byte
  `flags` field the target does not have.
- **put (0x00B1BC40).** `dynamic_cast`s to MessageQueueSpatialChat, then writes
  the scalar block from object offsets 0x20/0x22/0x24 as 2 bytes each and
  0x26/0x27 as 1 byte each — **2/2/2/1/1**, no uint32 `flags`. The lineage
  `put` writes `flags` as uint32.

So the target's MessageQueueSpatialChat predates the `flags` field (or uses a
different wire layout). Genuine version skew; both rows demoted.

## Action taken

Seven rows demoted `source-matched` → `divergent` in `symbols/functions.csv`;
each evidence string gained `;divergent:2026-12-06;version-skew:<reason>`
(house style, cf. 0x007A5EA0). Names, lineage, unit and confidence unchanged.
Nothing promoted.

| VA | name | reason |
|---|---|---|
| 0x00ABE0B0 | PositionVertexIndexer::PositionVertexIndexer | older PVI: float-tolerance member, rb-tree map of vector<int> |
| 0x00ABE170 | PositionVertexIndexer::~PositionVertexIndexer | same |
| 0x00ABE3A0 | PositionVertexIndexer::addVertex | same (tolerance merge, _ftol key) |
| 0x00ABE640 | PositionVertexIndexer::clear | same (destroys vector<int> node values) |
| 0x00ABE740 | PositionVertexIndexer::getVertices | same (body is detach/release, not getVertices) |
| 0x00B1BA00 | MessageQueueSpatialChatArchive::get | target lacks uint32 flags (scalar block 2/2/2/1/1) |
| 0x00B1BC40 | MessageQueueSpatialChatArchive::put | same |

## Verification

- `symbols.py check` → **161123 rows, 0 errors**.
- Status distribution: source-matched 74 → 67, divergent 10 → 17 (csv-module
  counts; the stale `data/status.json` still shows the pre-D8a numbers and is
  a separate P0.1 regen task).
- Recomp plan: `recomp_plan.py` branches only on `("reconstructed","verified")`
  and the units.csv count columns (named/strong/tentative/reconstructed/verified)
  do not depend on source-matched vs divergent, so the demotion changes no
  count. A plan regen was run to confirm (and to catch up any pending
  assignment from the earlier registry-fix pass); see the commit for the diff.

## Not addressed

- The blocked items (sharedInputMap, sharedMemoryManager/OsNewDel, SseMath)
  still need a user decision.
- The 5990-row unassigned-unit backlog (handoff §4) is a separate task.
- Reconstructing the OLDER PositionVertexIndexer / MessageQueueSpatialChat from
  the binary (what `divergent` now implies) is future work, not done here.