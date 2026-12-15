# S2 — sharedFoundation layout asserts

**Level:** S2 (layout asserts) — `docs/methodology.md`
**Area:** sharedFoundation
**Units under test:** CrcString, MemoryBlockManager, MessageQueue (the D3
sharedFoundation units with target-measured layouts).

## What it checks

`layout_asserts.h` holds `static_assert(sizeof(...) == N)` and
`static_assert(offsetof(Class, member) == N)` against target-derived values.
The asserts fire at compile time of the Win32 harness (or any 32-bit build of
the reconstructed units). A pass means the reconstructed class layouts are
byte-for-byte the target's.

## Target-derived ground truth

| Value | Source (target VA) |
|---|---|
| `sizeof(CrcString) == 8`, `m_crc@4` | ctors `0x00AA2D70` / `0x00AA2DC0` (vtable@0, m_crc@4) |
| `sizeof(MemoryBlockManager) == 0x10` | ctor `0x00AA2700` (m_name@0, m_shared@4, m_currentNumberOfElements@8, m_allocator@0xC) |
| `sizeof(MessageQueue) == 0x14` | ctor `0x00AA6050` (five pointers @0/4/8/0xC/0x10) |
| `MessageQueue::Message` (16 bytes) | ctor `0x00AA6030` (m_message@0, m_value@4, m_data@8, m_flags@0xC) |

`MessageQueue::Message` is a private nested type, so its layout is documented
in the header rather than asserted (naming it would require friend access).

## How to run

The asserts are header-only. The Win32 harness includes
`verify/s2/sharedFoundation/foundation-layout/layout_asserts.h` from a TU that
has the reconstructed units' public headers on its include path. Compile
failure = fail; clean compile = pass. (Cannot be run on the Linux rig — no
MSVC/Win32; the `offsetof` on private members relies on MSVC's access-bypassing
`offsetof` builtin, as in the file-stack asserts.)

## Expected result

`pass` — all `static_assert`s hold. Any failure names the offending
`sizeof`/`offsetof` and the expected value.
