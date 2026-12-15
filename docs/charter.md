# Charter

## Goal

Produce maintainable, buildable C++ source for `SwgClient_r 0.0.119.798` that
is functionally equivalent to the original binary. The result is the base for
a Pre-CU Reborn client that can later be modernized (x64, newer renderer)
without guessing at original behavior.

## End-state

1. Every non-trivial function in the target is classified and named in
   `symbols/functions.csv`.
2. Every function the game exercises has a reconstructed implementation in
   `src/` with status `verified`.
3. A Win32 build of `src/` runs against the original Pre-CU TRE set and a
   Pre-CU server, and passes the runtime differential suite in `verify/`.
4. All Pre-CU-only systems are reconstructed from the binary. These are absent
   from or replaced in the later lineage tree: the classic skills window,
   holocron, attribute modifiers, ticket submission, combat queue UI, legacy
   network messages and others.

## Non-goals

- Byte-identical matching. The original VC++ 6.0 + STLport toolchain is not a
  requirement. Matching may be tried later for single hot functions.
- Bypassing authentication, licensing or anti-tamper. None is in scope.
- Redistributing original game content.

## Principles

- **Target is authoritative.** The lineage tree (`config/base.lock.json`) is
  later-era code. It is an excellent seed for naming and reconstruction, but
  any difference resolves in favor of the binary.
- **Evidence per row.** Names, types and status changes cite evidence and
  confidence. Unknowns stay unknown.
- **Small, verifiable units.** Work proceeds per translation unit with a
  stopping condition and a verification step.
- **Reproducible.** Generated data is produced by committed tools from the
  hash-locked target.

## Relationship to other repositories

| Repository | Role |
|---|---|
| Clean-room research (separate) | Clean-room behavioral research and server-side evidence. Unchanged policy: no reconstructed source there. |
| Playable client restoration (separate) | Current playable x64 client restoration. Consumes verified findings from this repo. |
| Server and assets (separate) | Server and data. Wire and data contracts are cross-checked here. |
