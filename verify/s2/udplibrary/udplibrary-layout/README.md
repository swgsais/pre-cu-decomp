# S2 layout asserts — udplibrary network classes (D4)

`static_assert(sizeof/offsetof)` checks for the reconstructed `CommoditiesUdpLibrary`
classes, derived from the decompiled target. This is the network-area first slice of
P2.3 (S2 layout asserts for D4–D7); the values are fresh from the D8a/UdpLibrary
reconciliation, so the target-derived layouts are still in hand.

## Target build

- **SwgClient_r 0.0.119.798** (the locked decompilation target), 32-bit x86,
  little-endian. The library is namespaced `CommoditiesUdpLibrary` (the decompiled
  symbols read `CommoditiesUdpLibrary::UdpManager::...`).
- All `sizeof` / `offsetof` values below were read out of the decompiled
  constructors, initializers and `operator new` allocation sites — never guessed.

## Derivation source per value

| Class | Value | Derived from |
|---|---|---|
| `UdpIpAddress` | `sizeof == 4`, `mIp@0` | single `unsigned int mIp` member (UdpLibrary.hpp:107); ctor 0x012C0970 stores it at 0 |
| `LogicalPacket` | `sizeof == 12`, `mRefCount@4`, `mReliableQueueNext@8` | ctor 0x012C84A0: `*in_ECX = vftable`, `in_ECX[1] = 1`, `in_ECX[2] = 0` |
| `SimpleLogicalPacket` | `sizeof == 20`, `mData@12`, `mDataLen@16` | base 12 + `mData` ptr + `mDataLen`; EventSendRaw::process 0x012C9E40 pads a 0x14 packet to 0x20 |
| `FixedLogicalPacket<N>` | `sizeof == 12 + N + 4`, `mData@12`, `mDataLen@12+N` | `mDataLen` last; CreateQuickLogicalPacket 0x012C8F30 allocates 0x90/0x110/0x210/0x410 for N=128/256/512/1024 |
| `UdpManager` | `sizeof == 0x2A4`, `mParams@0`, `mUdpSocket@0x190`, `mStartTtl@0x1B4`, `mErrorCondition@0x1B8`, `mRefCount@0x2A0` | ctor 0x012C0BC0 copies `mParams` in as 0x59 dwords (0xE0) and sets `in_ECX[0xA8]=1`; CreateAndBindSocket 0x012C1230 writes mUdpSocket/mStartTtl/mErrorCondition |
| `UdpConnection` | `sizeof == 0x340`, `mRefCount@0x2C`, `mStatus@0x30`, `mUdpManager@0x38`, `mConnectCode@0x3C`, `mConnectionStats@0x40`, `mChannel@0x10C`, `mConnectionConfig@0x11C`, `mMultiBufferData@0x158`, `mMultiBufferPtr@0x15C`, `mOrderedCountOutgoing2@0x164` | ctors 0x012C2810/0x012C2880 set `in_ECX[0xC]` (mRefCount); Init 0x012C2950 initialises the rest; EstablishConnection 0x012C1990 allocates `operator new(0x340)` |
| `UdpManagerHandler` / `UdpConnectionHandler` | `sizeof == 4` | pure-virtual callback bases, no data members (UdpHandler.hpp) |

`UdpConnection` is **not** polymorphic: its first base `PriorityQueueMember` has no
vtable, so the three priority/hash bases are empty and the object starts with
`mPriorityQueuePosition`. That is why `mRefCount` sits at 0x2C rather than after a
vtable pointer.

## Verification caveat

**These asserts cannot be run on the Linux rig.** They compile the reconstructed
Win32 headers (`udplibrary/UdpLibrary.hpp`, `UdpHandler.hpp`) and fire `static_assert`
at compile time; the reconstructed units build with MSVC on Windows. On this rig the
Win32 headers are not compilable (the udplibrary WIN32/winsock2 branch has no stubs —
see the D8a findings doc), so the asserts are **authored here and verified in the
Win32 harness** (D8), exactly like the sharedFoundation S2 test. The values above are
target-derived and ready to fire; nothing here is a guess.

## Result on this rig (structure check, 2026-12-05)

Although the Win32 harness is not available here, the asserts were compiled against
the reconstructed headers with `g++ -m32 -fsyntax-only` (the udplibrary headers are
platform-neutral for layout; the Linux `#else` branch was used). Result:

- **PASS (lineage matches target):** `UdpIpAddress`, `LogicalPacket`,
  `SimpleLogicalPacket`, `FixedLogicalPacket<128/256/512/1024>`, `UdpManagerHandler`,
  `UdpConnectionHandler`.
- **FAIL (lineage diverges from target) — genuine S2 findings:**
  - `sizeof(UdpManager)`: lineage computes **0x294**, target is **0x2A4**.
  - `sizeof(UdpConnection)`: lineage computes **0x32C**, target is **0x340**.
  - Member offsets after the first divergent struct shift by 4 bytes each
    (e.g. `mStartTtl` lineage 0x1B0 vs target 0x1B4; `mChannel` 0x108 vs 0x10C;
    `mMultiBufferData` 0x154 vs 0x158; `mOrderedCountOutgoing2` 0x160 vs 0x164).

The root cause is that the target's `UdpManager::Params` / `UdpConnectionStatistics`
structs are a different size than the lineage's (the target ctor copies Params in as
0x59 dwords = 0x164 bytes, yet the later member offsets imply Params occupies only
0xE0 in the object — so the target's Params is *smaller* than the lineage's 0x164).
The shipped client was built from a slightly different UdpLibrary revision than the
2005-era lineage source. **These asserts encode the target layout (ground truth) and
will fail to compile against the current lineage until the layout is reconciled** —
which is exactly what an S2 layout assert is for. The `UdpManager` / `UdpConnection`
asserts are marked `DIVERGENCE` in the header.

To make `offsetof` reach the asserted members, the reconstructed headers make those
members `public` (access specifiers do not change the object layout; the core
`UdpLibrary.cpp` still compiles unchanged, verified on this rig).

## TODO (not derivable from the evidence at hand — left out, not invented)

- `UdpReliableChannel`: the ctor 0x012C6650 initialises its members but the
  decompilation is interleaved enough that a clean per-member offset map was not
  extracted; the class `sizeof` is likewise not pinned by a single allocation site
  yet. Re-derive from the ctor + the PhysicalPacket/IncomingQueueEntry vector
  allocations once a focused pass is done, then add the asserts.
- `UdpConnectionStatistics` full `sizeof`: the struct has 12 `udp_int64` counters
  plus a tail of `int` ping fields; the exact tail length was not confirmed from a
  single decompiled write, so no `sizeof(UdpConnectionStatistics)` assert is added
  (the `mConnectionStats@0x40` offset assert above is still valid).
- `Events` / `EventBase` and the `Event*` subclasses: these are placement-new'd into
  fixed buffers in `Events.cpp` (e.g. `EventSendRaw` padded to 0x20), so their
  `sizeof` is buffer-driven rather than allocation-driven; derive them from the
  `Events.cpp` buffer layout in a follow-up if desired.