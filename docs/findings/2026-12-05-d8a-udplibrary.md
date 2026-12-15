# D8a/UdpLibrary chunk — state, workflow, and gotchas

Date: 2026-12-05

The UdpLibrary network-transport chunk (queued in memory #11 as the next D8a
work, ahead of the Service/NetworkHandler/Connection network classes). This doc
records the chunk state after the first session of work, the reconstruction
workflow template established with UdpManagerMT, and the syntax-check
environment gotchas.

## Chunk structure and state

UdpLibrary = a 3rd-party SOE UDP core + engine-side MT wrappers.

| Piece | Path | fns | State |
|---|---|---:|---|
| Core (3rd-party) | `external/3rd/library/udplibrary/UdpLibrary.cpp` (+ `.hpp`, hashtable/priority/PointerDeque/UdpHandler/udpclient headers) | 108 | **reconstructed 2026-12-05** |
| UdpConnectionMT | `sharedNetwork/.../UdpLibraryMT/UdpConnectionMT.cpp` | 33 | reconstructed (D4, `7db12bd`) |
| UdpManagerHandlerMT | `.../UdpLibraryMT/UdpManagerHandlerMT.cpp` | 19 | reconstructed (D4) |
| UdpConnectionHandlerMT | `.../UdpLibraryMT/UdpConnectionHandlerMT.cpp` | 8 | reconstructed (D4) |
| UdpManagerMT | `.../UdpLibraryMT/UdpManagerMT.cpp` | 9 | **reconstructed 2026-12-05** (`f303c1e`) |
| UdpLibraryMT | `.../UdpLibraryMT/UdpLibraryMT.cpp` | 9 | **reconstructed 2026-12-05** (`d24403d`) |
| Events | `.../UdpLibraryMT/Events.cpp` | 25 | **reconstructed 2026-12-05** |
| UdpMiscMT | `.../UdpLibraryMT/UdpMiscMT.cpp` | 1 | **reconstructed 2026-12-05** (`d24403d`) |

Core classes: UdpManager (34), UdpConnection (36), UdpReliableChannel (19),
UdpMisc (11), LogicalPacket (4), UdpIpAddress (2).

**All 143 remaining fns reconciled (second session, 2026-12-05): the chunk is
complete.** UdpMiscMT (1, `d24403d`), UdpLibraryMT (9, `d24403d`), Events (25),
core UdpLibrary (108) — all verified lineage==target, **0 divergent**. The core
was reconciled by three parallel subagents (UdpManager 33, UdpConnection 36,
UdpReliableChannel+packets 29) plus the main agent (10 small-class fns); member
layouts, the UdpPacketType/winsock constants, and the inlined templates
(PriorityQueue/ObjectHashTable/PoolReturn/AddressHashValue) were cross-checked.
The core is the foundation (the wrappers wrap UdpManager/UdpConnection).

Seeded files carry the provenance header (`// seed: lineage ...`,
`// status: see symbols/functions.csv`). Seeded-but-unreconciled files are
inert: their registry rows stay `named` and they are NOT in `recomp/units.cmake`
(0 reconstructed fns), so they are not built.

## Workflow template (established with UdpManagerMT)

1. **Source is seeded** (provenance header + lineage body). For the core, the
   headers were already materialized; the `.cpp` was seeded in `f9729bf`.
2. **Reconcile each function** against the decompiled target:
   - Get the VA from `symbols/functions.csv` (the `va` column).
   - Read the target: `<decomp-vault>/decompiled/<AABB>/<AABBCCDD>.c`
     (e.g. VA `0x012BCCF0` → `decompiled/012B/012BCCF0.c`).
   - Compare the target body to the lineage body. **The UdpLibrary lineage is
     target-close** (all 9 UdpManagerMT fns matched; `GetLocalPort` =
     `getsockname`+`ntohs` exactly) — same as the D3 file stack. So
     reconciliation is mostly *verify-and-promote*; where the target differs,
     rewrite to the target and mark `// DIVERGENCE:`.
   - Wrapper idiom decoded: `Guard lock(UdpLibraryMT::getMutex())` compiles to
     `UdpLibraryMT::getMutex(); FUN_00b5b400()` (enter) … `FUN_00b5b410()`
     (leave). `UdpManager::SetHandler(0)` / `Release()` inline to direct
     stores / refcount-decrement+delete in the target.
3. **Syntax-check** the unit (see the env gotcha below — this is the tricky part).
4. **Promote** the rows in `symbols/functions.csv`:
   - `status` → `reconstructed`
   - `area` → the unit's library area (`sharedNetwork` for the MT wrappers;
     decide the core's area when reconciling it — it is `external/3rd/...`)
   - `unit` → `src/<unit-rel-path>` (with the `src/` prefix)
   - `evidence` → append `;reconstructed:<date>;syntax:g++-m32`
   - `confidence` → leave as-is
   Use the `symbols` module (`tools/python/symbols.py` `load()`/`save()`), as
   the `mark_*.py` scripts do.
5. **Regenerate the plan**: `python tools/python/recomp_plan.py
   <lineage-src>` (takes ~3-4 min; updates
   `data/recomp/units.csv`, `summary.json`, `exceptions.csv`,
   `recomp/units.cmake`, `recomp/include/recomp_target.h`).
6. **`symbols.py check` = 0 errors**, then commit + `qdecomp-sync push`.

## Syntax-check environment (gotcha — read this first)

The seeded/reconciled units include the sharedNetwork + sharedFoundation
header chain, which hits `FirstPlatform.h` (MSVC typedefs) and `FloatMath.h`
(`inline float abs(float)` conflicts with real libstdc++'s `std::abs(float)`).

- **DO NOT use `cc-stubs/stubs`** (the fake C containers): with GCC 14 its
  `cstdarg`/`stdio` collide with the real `stdarg.h` (`va_start` redefined).
  That env is broken on this rig now.
- **USE the R1-driver shadow env** (proven for UdpManagerMT, exit 0):
  `tools/m32-g++` (real 32-bit libstdc++) + the R1 driver's shadow dir first
  (its `sharedFoundation/FloatMath.h` GCC-guard shadow + `windows.h`/First*
  stubs) + `cc-stubs/include` + `repo/src` + the sharedNetwork/udplibrary dirs:

```sh
cd <rig>/repo
DRV=verify/r1/sharedFile/tre-load/driver
S=<rig>/cc-stubs
INC="-I$DRV -I$S/include -Isrc \
  -Isrc/engine/shared/library/sharedNetwork/include/public \
  -Isrc/engine/shared/library/sharedNetwork/src/shared \
  -Isrc/engine/shared/library/sharedNetwork/src/shared/UdpLibraryMT \
  -Isrc/external/3rd/library/udplibrary"
while IFS= read -r line; do inc="${line#*\"}"; inc="${inc%%\"*}"; inc="${inc#\$\{DECOMP_SRC\}}"; INC="$INC -Isrc$inc"; done \
  < <(grep -oE '"\$\{DECOMP_SRC\}[^"]*"' recomp/includes.cmake)
./tools/m32-g++ -m32 -std=c++11 -DPLATFORM_WIN32 -DPRODUCTION=1 -DDEBUG_LEVEL=0 \
  -fsyntax-only $INC <unit.cpp>
```

The R1 driver's `driver/sharedFoundation/FloatMath.h` shadow (GCC guard on the
`_MSC_VER < 1300` float overloads) is what makes real-libstdc++ syntax checks
work. It lives under `verify/.../driver/`; if that is awkward for non-driver
units, promote the shadow to a shared location (e.g. a `cc-stubs/shadows/` dir
on the include path) — but do NOT patch `repo/src`'s FloatMath.h (faithful
source) or the `cc-stubs` symlink target.

## Milestone note

`recomp_plan.py` reclassified the sharedNetwork MT wrappers (UdpManagerMT,
UdpLibraryMT, UdpMiscMT, Events) from D8a to **D4** on regeneration (the
assign_units cascade keys off the sharedNetwork area, a D4 library). The core
UdpLibrary.cpp is in the `udplibrary` area, which `MILESTONES` also lists under
**D4** — so once reconstructed it classifies as D4 too. (An `area_of` bug —
splitting on `"library/"`, which `"udplibrary"` itself contains — had given the
core an empty area and mis-classified it as milestone D5; fixed 2026-12-05 by
splitting on `"/library/"`. Verified: only the core row changes.) The milestone
tag is organizational — what matters is the registry `status` and `units.cmake`
membership.

## Core syntax-check caveat

The core UdpLibrary.cpp passes `g++ -m32 -fsyntax-only`, but via the **Linux**
`#else` branch (`-DPLATFORM_WIN32` does not define `WIN32`). The target's
WIN32/winsock2 branch cannot be syntax-checked on this rig: cc-stubs has
`winsock.h` but not `winsock2.h`/`ws2tcpip.h`, and the `winsock.h` stub's
FD_ZERO/FD_SET macros collide with Linux `sys/select.h`. The WIN32-specific
blocks (ioctlsocket, WSAStartup/WSACleanup, winsock types) are small, simple,
and body-reconciled against the target by the subagents; full Win32 compile
validation is deferred to D8 (remote Windows build), consistent with the
standing "syntax check is not the S1 Win32 build" caveat.

## Relationship to the rest of D8a / the network classes

Memory #11: the higher network classes (Service / NetworkHandler / Connection)
depend on UdpManagerMT / UdpConnectionMT, so UdpLibrary comes first. The core
UdpLibrary.cpp (108 fns) is the foundation the wrappers wrap; reconcile it
before or alongside the remaining wrappers. `GodClientData.cpp` (2,090 fns)
remains out of scope (decision 2026-12-03).