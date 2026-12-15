// S2 layout asserts for the reconstructed sharedFoundation units (D3).
//
// Target-derived values (SwgClient_r 0.0.119.798):
//   - sizeof / member offsets from the decompiled constructors and accessors.
//   - CrcString is an abstract base: {vptr, m_crc}.
//   - MemoryBlockManager: {m_name, m_shared, m_currentNumberOfElements,
//     m_allocator}; the nested Allocator is non-polymorphic, 8 words.
//   - MessageQueue::Message is 4 words; MessageQueue is 5 pointers.
//
// Compile into the Win32 harness (or any 32-bit build of the reconstructed
// units) and let the static_asserts fire. All values are little-endian x86.

#ifndef RECOMP_VERIFY_SHARED_FOUNDATION_LAYOUT_H
#define RECOMP_VERIFY_SHARED_FOUNDATION_LAYOUT_H

#include <cstddef>

#include "sharedFoundation/CrcString.h"
#include "sharedFoundation/MemoryBlockManager.h"
#include "sharedFoundation/MessageQueue.h"

// ----------------------------------------------------------------------
// CrcString (abstract base): vptr + m_crc.
//   ctor 0x00AA2D70 / 0x00AA2DC0 store the vtable at 0 and m_crc at 4.
// ----------------------------------------------------------------------
static_assert(sizeof(CrcString) == 8, "CrcString layout");
static_assert(offsetof(CrcString, m_crc) == 4, "CrcString::m_crc");

// ----------------------------------------------------------------------
// MemoryBlockManager: verified against the decompiled ctor 0x00AA2700.
//   m_name@0, m_shared@4, m_currentNumberOfElements@8, m_allocator@0xC.
// ----------------------------------------------------------------------
static_assert(sizeof(MemoryBlockManager) == 0x10, "MemoryBlockManager layout");
static_assert(offsetof(MemoryBlockManager, m_name)                    == 0,  "MemoryBlockManager::m_name");
static_assert(offsetof(MemoryBlockManager, m_shared)                  == 4,  "MemoryBlockManager::m_shared");
static_assert(offsetof(MemoryBlockManager, m_currentNumberOfElements) == 8,  "MemoryBlockManager::m_currentNumberOfElements");
static_assert(offsetof(MemoryBlockManager, m_allocator)               == 0xC, "MemoryBlockManager::m_allocator");

// ----------------------------------------------------------------------
// MessageQueue: five pointers (verified against the reconstructed header,
// reconciled to the decompiled ctor 0x00AA6050).
// ----------------------------------------------------------------------
static_assert(sizeof(MessageQueue) == 0x14, "MessageQueue layout");
static_assert(offsetof(MessageQueue, m_messageQueue1)   == 0,  "MessageQueue::m_messageQueue1");
static_assert(offsetof(MessageQueue, m_messageQueue2)   == 4,  "MessageQueue::m_messageQueue2");
static_assert(offsetof(MessageQueue, m_messageQueueRead)  == 8,  "MessageQueue::m_messageQueueRead");
static_assert(offsetof(MessageQueue, m_messageQueueWrite) == 0xC, "MessageQueue::m_messageQueueWrite");
static_assert(offsetof(MessageQueue, m_notification)    == 0x10, "MessageQueue::m_notification");

// MessageQueue::Message is a private nested type (4 words: m_message@0,
// m_value@4, m_data@8, m_flags@0xC; 16 bytes, verified against ctor
// 0x00AA6030 which zeroes all four). Naming it from here would require friend
// access, so its layout is documented rather than asserted.

#endif // RECOMP_VERIFY_SHARED_FOUNDATION_LAYOUT_H
