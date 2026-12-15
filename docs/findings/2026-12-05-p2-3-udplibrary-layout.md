# P2.3 — S2 layout asserts: udplibrary network classes (D4)

Date: 2026-12-05
Scope: first slice of P2.3 (S2 layout asserts for D4–D7), network area, using the
udplibrary classes just reconciled in the D8a/UdpLibrary chunk so the target-derived
layouts are fresh.

## What was done

Added `verify/s2/udplibrary/udplibrary-layout/` (`layout_asserts.h` + `README.md`),
following the `verify/s2/sharedFoundation/foundation-layout/` pattern:
`static_assert(sizeof/offsetof)` against target-derived values, with the derivation
source documented per value.

Every value was derived from the decompiled target — constructors, initializers and
`operator new` allocation sites reconciled in the D8a/UdpLibrary chunk — never guessed:

- `UdpIpAddress` (4B), `LogicalPacket` (12B), `SimpleLogicalPacket` (20B),
  `FixedLogicalPacket<128/256/512/1024>` (0x90/0x110/0x210/0x410),
  `UdpManagerHandler` / `UdpConnectionHandler` (4B, vtable only).
- `UdpManager` (target 0x2A4) and `UdpConnection` (target 0x340) member offsets from
  the ctors (0x012C0BC0 / 0x012C2810 / 0x012C2880 / 0x012C2950), `EstablishConnection`
  (0x012C1990, `operator new(0x340)`) and `CreateAndBindSocket` (0x012C1230).

## Key finding — lineage layout diverges from target (UdpManager / UdpConnection)

Compiling the asserts against the reconstructed headers with `g++ -m32 -fsyntax-only`
(the udplibrary headers are layout-neutral across platforms; Linux `#else` branch)
showed:

- **PASS:** `UdpIpAddress`, `LogicalPacket`, `SimpleLogicalPacket`,
  `FixedLogicalPacket<N>`, `UdpManagerHandler`, `UdpConnectionHandler`.
- **FAIL (genuine S2 findings):**
  - `sizeof(UdpManager)`: lineage **0x294** vs target **0x2A4**.
  - `sizeof(UdpConnection)`: lineage **0x32C** vs target **0x340**.
  - Member offsets after the first divergent struct shift by 4 bytes each
    (`mStartTtl` 0x1B0 vs 0x1B4; `mChannel` 0x108 vs 0x10C; `mMultiBufferData` 0x154
    vs 0x158; `mOrderedCountOutgoing2` 0x160 vs 0x164).

Root cause: the target's `UdpManager::Params` / `UdpConnectionStatistics` structs are
a different size than the lineage's. The target ctor copies Params in as 0x59 dwords
(0x164 bytes), yet the later member offsets imply Params occupies only 0xE0 in the
object — so the target's Params is *smaller* than the lineage's 0x164. The shipped
client was built from a slightly different UdpLibrary revision than the 2005-era
lineage source.

The asserts encode the **target** layout (ground truth) and are marked `DIVERGENCE`
for `UdpManager` / `UdpConnection`; they will fail to compile against the current
lineage until the layout is reconciled. That is the point of an S2 layout assert.

## Mechanism notes

- `offsetof` on protected/private members is an error in GCC even with a `friend`
  declaration (verified with a minimal test), so the reconstructed headers make the
  asserted members `public`. Access specifiers do not change the object layout; the
  core `UdpLibrary.cpp` still compiles unchanged (verified, EXIT 0).
- The cc-stubs `udplibrary/` headers are symlinks to the read-only lineage, so the
  syntax check used a /tmp overlay of the edited headers. The Win32 harness (D8) will
  use the repo headers directly.
- `offsetof` on the polymorphic `LogicalPacket` family is conditionally-supported
  (warning only); the values are correct for the MSVC x86 target.

## Status

- `symbols.py check` = 0 errors (161123 rows). No registry/plan change (layout asserts
  are a verify artifact; the header access-specifier edits do not affect the registry).
- Core `UdpLibrary.cpp` still syntax-checks (EXIT 0) after the header edits.
- Full Win32-harness verification deferred to D8 (the asserts are authored and
  structure-checked here).

## Next

- Reconcile the `UdpManager::Params` / `UdpConnectionStatistics` / `UdpConnection`
  member tail to the target revision so the DIVERGENCE asserts pass (a layout
  reconciliation, separate from the function reconciliation already done).
- Continue P2.3 with the remaining D4–D7 areas (sharedNetwork messages, UI mediators,
  game objects), then P2.4 (R2/R3 test definitions vs Core3).