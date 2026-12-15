// S2 layout asserts for the reconstructed udplibrary network classes (D4).
//
// Target-derived values (SwgClient_r 0.0.119.798, "CommoditiesUdpLibrary"):
//   - sizeof / member offsets come from the decompiled constructors,
//     initializers and `operator new` allocation sites reconciled in the
//     D8a/UdpLibrary chunk (docs/findings/2026-12-05-d8a-udplibrary.md).
//
// IMPORTANT — these asserts encode the TARGET's layout, which the current
// lineage reconstruction does NOT yet match for UdpManager / UdpConnection.
// The lineage is the 2005-era UdpLibrary source; the shipped client was built
// from a slightly different revision whose Params / statistics structs are
// smaller/larger, so the computed sizeof/offsetof differ. The asserts below
// are the ground truth; they will FAIL to compile against the current lineage
// until the layout is reconciled (see the DIVERGENCE notes and README.md).
// The packet/handler classes (LogicalPacket family, UdpIpAddress, the handler
// bases) DO match the lineage and pass today.
//
// The reconstructed headers make the asserted members public so offsetof can
// reach them (access specifiers do not change the object layout).

#ifndef RECOMP_VERIFY_UDPLIBRARY_LAYOUT_H
#define RECOMP_VERIFY_UDPLIBRARY_LAYOUT_H

#include <cstddef>

#include "udplibrary/UdpLibrary.hpp"
#include "udplibrary/UdpHandler.hpp"

// ----------------------------------------------------------------------
// UdpIpAddress: single unsigned int mIp.  MATCHES the lineage.
//   GetAddress()/operator== read mIp; the ctor 0x012C0970 stores it at 0.
// ----------------------------------------------------------------------
static_assert(sizeof(UdpIpAddress) == 4, "UdpIpAddress layout");
static_assert(offsetof(UdpIpAddress, mIp) == 0, "UdpIpAddress::mIp");

// ----------------------------------------------------------------------
// LogicalPacket base: {vptr, mRefCount, mReliableQueueNext} = 12 bytes.
//   MATCHES the lineage.  ctor 0x012C84A0: *in_ECX = vftable; in_ECX[1] = 1;
//   in_ECX[2] = 0.
// ----------------------------------------------------------------------
static_assert(sizeof(LogicalPacket) == 12, "LogicalPacket layout");
static_assert(offsetof(LogicalPacket, mRefCount) == 4, "LogicalPacket::mRefCount");
static_assert(offsetof(LogicalPacket, mReliableQueueNext) == 8, "LogicalPacket::mReliableQueueNext");

// ----------------------------------------------------------------------
// SimpleLogicalPacket : LogicalPacket {mData, mDataLen} = 12 + 4 + 4 = 20.
//   MATCHES the lineage.  EventSendRaw::process (0x012C9E40) pads the event to
//   0x20 for a 0x14 packet.
// ----------------------------------------------------------------------
static_assert(sizeof(SimpleLogicalPacket) == 20, "SimpleLogicalPacket layout");
static_assert(offsetof(SimpleLogicalPacket, mData) == 12, "SimpleLogicalPacket::mData");
static_assert(offsetof(SimpleLogicalPacket, mDataLen) == 16, "SimpleLogicalPacket::mDataLen");

// ----------------------------------------------------------------------
// FixedLogicalPacket<N> : LogicalPacket {mData[N], mDataLen} = 12 + N + 4.
//   MATCHES the lineage.  mDataLen is last (CreateQuickLogicalPacket 0x012C8F30
//   writes the length at size-4).  Allocation sizes for N=128/256/512/1024 are
//   0x90/0x110/0x210/0x410, confirming 12 + N + 4.
// ----------------------------------------------------------------------
static_assert(sizeof(FixedLogicalPacket<128>) == 0x90, "FixedLogicalPacket<128> layout");
static_assert(sizeof(FixedLogicalPacket<256>) == 0x110, "FixedLogicalPacket<256> layout");
static_assert(sizeof(FixedLogicalPacket<512>) == 0x210, "FixedLogicalPacket<512> layout");
static_assert(sizeof(FixedLogicalPacket<1024>) == 0x410, "FixedLogicalPacket<1024> layout");
static_assert(offsetof(FixedLogicalPacket<128>, mData) == 12, "FixedLogicalPacket<128>::mData");
static_assert(offsetof(FixedLogicalPacket<128>, mDataLen) == 12 + 128, "FixedLogicalPacket<128>::mDataLen");

// ----------------------------------------------------------------------
// UdpManagerHandler / UdpConnectionHandler: pure-virtual callback bases,
//   no data members.  MATCHES the lineage.  sizeof is the vtable pointer only.
//   (UdpManagerHandler has 5 virtuals, UdpConnectionHandler 7; neither adds
//   data, so both are 4 bytes on x86.)
// ----------------------------------------------------------------------
static_assert(sizeof(UdpManagerHandler) == 4, "UdpManagerHandler layout");
static_assert(sizeof(UdpConnectionHandler) == 4, "UdpConnectionHandler layout");

// ======================================================================
// DIVERGENCE — UdpManager.  The target layout below does NOT match the
// current lineage (lineage computes sizeof=0x294).  Target evidence:
//   - ctor 0x012C0BC0 sets mRefCount at in_ECX[0xA8] -> 0x2A0, and it is the
//     last member -> sizeof = 0x2A4.
//   - the ctor copies Params in as 0x59 dwords (0x164 bytes) from a temp, but
//     the later member offsets (mUdpSocket@0x190, mStartTtl@0x1B4,
//     mErrorCondition@0x1B8) imply Params occupies only 0xE0 in the object —
//     i.e. the target's Params struct is SMALLER than the lineage's 0x164.
//   - CreateAndBindSocket 0x012C1230 writes mUdpSocket@0x190, mStartTtl@0x1B4,
//     mErrorCondition@0x1B8.
// Reconcile the Params / UdpManager member list to the target revision, then
// these asserts pass.
// ======================================================================
static_assert(sizeof(UdpManager) == 0x2A4, "UdpManager layout (target; lineage computes 0x294)");
static_assert(offsetof(UdpManager, mParams) == 0, "UdpManager::mParams");
static_assert(offsetof(UdpManager, mUdpSocket) == 0x190, "UdpManager::mUdpSocket (target)");
static_assert(offsetof(UdpManager, mStartTtl) == 0x1B4, "UdpManager::mStartTtl (target)");
static_assert(offsetof(UdpManager, mErrorCondition) == 0x1B8, "UdpManager::mErrorCondition (target)");
static_assert(offsetof(UdpManager, mRefCount) == 0x2A0, "UdpManager::mRefCount (target)");

// ======================================================================
// DIVERGENCE — UdpConnection.  The target layout below does NOT match the
// current lineage (lineage computes sizeof=0x32C).  Target evidence:
//   - EstablishConnection 0x012C1990 allocates operator new(0x340) -> sizeof
//     = 0x340.
//   - ctors 0x012C2810/0x012C2880 set mRefCount at in_ECX[0xC] -> 0x2C;
//     Init 0x012C2950 initialises mStatus@0x30, mUdpManager@0x38,
//     mConnectCode@0x3C, mConnectionStats@0x40, mChannel[4]@0x10C,
//     mConnectionConfig.encryptCode@0x11C, mMultiBufferData@0x158,
//     mMultiBufferPtr@0x15C, mOrderedCountOutgoing2@0x164.
//   - UdpConnection is NOT polymorphic (the first base PriorityQueueMember has
//     no vtable), so the object starts with mPriorityQueuePosition.
// The extra 0x14 bytes over the lineage come from the target's larger
// UdpConnectionStatistics / member tail.  Reconcile, then these pass.
// ======================================================================
static_assert(sizeof(UdpConnection) == 0x340, "UdpConnection layout (target; lineage computes 0x32C)");
static_assert(offsetof(UdpConnection, mRefCount) == 0x2C, "UdpConnection::mRefCount");
static_assert(offsetof(UdpConnection, mStatus) == 0x30, "UdpConnection::mStatus");
static_assert(offsetof(UdpConnection, mUdpManager) == 0x38, "UdpConnection::mUdpManager");
static_assert(offsetof(UdpConnection, mConnectCode) == 0x3C, "UdpConnection::mConnectCode");
static_assert(offsetof(UdpConnection, mConnectionStats) == 0x40, "UdpConnection::mConnectionStats");
static_assert(offsetof(UdpConnection, mChannel) == 0x10C, "UdpConnection::mChannel (target)");
static_assert(offsetof(UdpConnection, mConnectionConfig) == 0x11C, "UdpConnection::mConnectionConfig (target)");
static_assert(offsetof(UdpConnection::Configuration, encryptCode) == 0, "UdpConnection::Configuration::encryptCode");
static_assert(offsetof(UdpConnection, mMultiBufferData) == 0x158, "UdpConnection::mMultiBufferData (target)");
static_assert(offsetof(UdpConnection, mMultiBufferPtr) == 0x15C, "UdpConnection::mMultiBufferPtr (target)");
static_assert(offsetof(UdpConnection, mOrderedCountOutgoing2) == 0x164, "UdpConnection::mOrderedCountOutgoing2 (target)");

#endif  // RECOMP_VERIFY_UDPLIBRARY_LAYOUT_H