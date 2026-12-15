# PositionVertexIndexer — target object layout confirmation (2026-12-06)

Purpose: confirm the target binary's `PositionVertexIndexer` object layout from
the decompiled bodies before re-reconstructing the unit (session-3 follow-up,
carried from `2026-12-06-unverifiable-recheck.md`). Evidence: decompiled C in
`<decomp-vault>/decompiled/<4hex>/<va>.c`.

## Confirmed layout (target 0.0.119.798)

| Offset | Size | Member | Evidence |
|---|---|---|---|
| 0x0 | 4 | `float` merge-tolerance (init 0) | ctor 0x00ABE0B0 `*this = 0`; addVertex 0x00ABE3A0 compares `dx²+dy²+dz² <= *this` |
| 0x4 | 4 | `VectorVector* m_vertices` | reserve 0x00ABE250, getNumberOfVertices 0x00ABE620, getVertex 0x00ABE710 all read `*(this+4)` |
| 0x8 | 4 | `VertexIndexMap* m_indexMap` | ctor 0x00ABE0B0 stores the map object at `this[2]` |

Object size 12 bytes — the sole caller `collisionSplit` (0x0076FC20) zero-inits
three words (`local_3c/local_38/local_34`) before calling the ctor.

This differs from BOTH lineage trees, whose class has only two members
(`VectorVector* m_vertices` at offset 0, `VertexIndexMap* m_indexMap` at
offset 4) and no leading float. The target is an older revision.

## Members the 3 already-`reconstructed` methods touch

reserve (0x00ABE250), getNumberOfVertices (0x00ABE620), getVertex (0x00ABE710):

- `m_vertices` — offset 0x4, 4-byte pointer.
- The `VectorVector` object it points to (STLport `stdvector` layout), 12 bytes:
  - `begin` (V+0x0), `end` (V+0x4), `end_of_storage` (V+0x8).
  - reserve reads/writes all three; getNumberOfVertices reads begin+end
    (`(end-begin)/12`); getVertex reads begin (`*(begin + index*12)`).
- Each `Vector` element: 12 bytes (3 floats x/y/z).

They do **not** touch the float tolerance (offset 0x0) or `m_indexMap`
(offset 0x8). So the layout fix that makes them match is purely: put a 4-byte
member ahead of `m_vertices` so it lands at offset 0x4.

## Element / container sizes (confirmed)

- `Vector` = 12 bytes (3 floats): getVertex indexes `index*0xc`;
  getNumberOfVertices divides by `0xc`.
- `VectorVector` = 12 bytes (begin/end/cap): getNumberOfVertices computes
  `(end-begin)/0xc`; reserve reallocates in `0xc`-byte units.

## Map structure (for the 5 divergent methods — NOT yet resolved)

The target's `m_indexMap` is an rb-tree-style container, not the lineage's hash
container:

- ctor allocates a 24-byte node and sets `node.left = node.right = node`
  (rb-tree header); the 12-byte map object is `[header_ptr, count]`.
- clear (0x00ABE640) and addVertex (0x00ABE3A0) use rb-tree find / insert /
  erase-subtree and deallocate 24-byte nodes.
- Node = 24 bytes = 16-byte rb-tree base + 8-byte value. The value at
  node+0x14 is a **pointer to a heap 12-byte `vector<int>`**: addVertex
  push_back's an int index into it; clear destroys it per node.
- addVertex derives the key via `_ftol()/2`, not `Crc::calculate`.

So the map is approximately `std::map<uint32, std::vector<int>*>` — NOT the
pristine `std::hash_multimap<uint32,int>` / working
`std::unordered_multimap<uint32,int>`. This structure is not fully pinned down
(the `[header_ptr, count]` map-object layout does not match a plain embedded
`std::map`), so the 5 divergent methods (ctor/dtor/addVertex/clear/getVertices)
must NOT be promoted until it is resolved.

## Implication for the re-reconstruction

- The 3 `reconstructed` methods are logic-correct but were compiled against a
  header with `m_vertices` at offset 0. Adding a 4-byte leading member (the
  target's float tolerance) puts `m_vertices` at offset 0x4 and makes them
  match. This is the safe, in-scope fix.
- The 5 `divergent` methods need the older map structure resolved first; they
  stay `divergent` for now.