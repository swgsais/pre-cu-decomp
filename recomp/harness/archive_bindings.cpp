// Build glue, not reconstructed code.
//
// archive/AutoDeltaByteStream.h declares the stream-by-pointer templates
// Archive::get<T> / Archive::put<T> without a body, and AutoVariable<T> /
// AutoDeltaVariable<T> call them. The types below only define the
// stream-by-reference functions (a reference and a pointer are the same at
// machine level, so the target has one function for both). Without a body the
// template call ends in a trap stub; each line here gives one type that body.
//
// Add a type only after checking that its reference-form get/put is declared
// in the header included here; otherwise the call would loop through the
// generic reference-form template in archive/Archive.h.

#include "sharedFoundation/FirstSharedFoundation.h"
#include "archive/Archive.h"
#include "archive/AutoDeltaByteStream.h"
#include "archive/ByteStream.h"

#include "localizationArchive/StringIdArchive.h"
#include "sharedFoundation/BitArray.h"
#include "sharedFoundation/NetworkId.h"
#include "sharedFoundation/NetworkIdArchive.h"
#include "sharedGame/MatchMakingId.h"
#include "sharedGame/ProsePackage.h"
#include "sharedGame/ProsePackageArchive.h"
#include "sharedGame/SuiPageData.h"
#include "sharedGame/SuiPageDataArchive.h"
#include "sharedGame/Waypoint.h"
#include "sharedNetworkMessages/AuctionData.h"
#include "sharedNetworkMessages/ChatAvatarId.h"
#include "sharedNetworkMessages/ChatAvatarIdArchive.h"
#include "sharedNetworkMessages/ChatPersistentMessageToClientData.h"
#include "sharedNetworkMessages/ChatPersistentMessageToClientDataArchive.h"
#include "sharedNetworkMessages/ChatRoomData.h"
#include "sharedNetworkMessages/ChatRoomDataArchive.h"
#include "sharedNetworkMessages/MessageQueueMissionGenericRequest.h"
#include "sharedNetworkMessages/MessageQueueMissionGenericRequestArchive.h"
#include "sharedNetworkMessages/MessageQueueMissionGenericResponse.h"
#include "sharedNetworkMessages/MessageQueueMissionGenericResponseArchive.h"
#include "sharedNetworkMessages/MessageQueueMissionListResponse.h"
#include "sharedNetworkMessages/MessageQueueMissionListResponseArchive.h"
#include "sharedNetworkMessages/NebulaLightningData.h"
#include "sharedUtility/Location.h"
#include "sharedUtility/LocationArchive.h"
#include "sharedUtility/PackedArchive.h"
#include "engine/shared/library/sharedNetworkMessages/src/shared/clientGameServer/AuctionDataArchive.h"
#include "engine/shared/library/sharedNetworkMessages/src/shared/clientGameServer/NebulaLightningArchive.h"
#include "StringId.h"

namespace Archive
{
#define RECOMP_BIND_ARCHIVE(T) \
	template <> void get<T >(ReadIterator *s, T &v) { get(*s, v); } \
	template <> void put<T >(ByteStream *s, const T &v) { put(*s, v); }

	RECOMP_BIND_ARCHIVE(NetworkId)
	RECOMP_BIND_ARCHIVE(NebulaLightningData)
	RECOMP_BIND_ARCHIVE(PackedTransform)
	RECOMP_BIND_ARCHIVE(BitArray)
	RECOMP_BIND_ARCHIVE(MatchMakingId)
	RECOMP_BIND_ARCHIVE(Location)
	RECOMP_BIND_ARCHIVE(Waypoint)
	RECOMP_BIND_ARCHIVE(SuiPageData)
	RECOMP_BIND_ARCHIVE(Auction::ItemDataDetails)
	RECOMP_BIND_ARCHIVE(ChatPersistentMessageToClientData)
	RECOMP_BIND_ARCHIVE(ChatAvatarId)
	RECOMP_BIND_ARCHIVE(ChatRoomData)
	RECOMP_BIND_ARCHIVE(ProsePackage)
	RECOMP_BIND_ARCHIVE(MessageQueueMissionGenericRequest)
	RECOMP_BIND_ARCHIVE(MessageQueueMissionGenericResponse)
	RECOMP_BIND_ARCHIVE(MessageQueueMissionListResponse)

	// StringId declares the pointer form itself.
	template <> void get<StringId>(ReadIterator *s, StringId &v) { void (*f)(ReadIterator *, StringId &) = &Archive::get; f(s, v); }
	template <> void put<StringId>(ByteStream *s, const StringId &v) { void (*f)(ByteStream *, const StringId &) = &Archive::put; f(s, v); }

#undef RECOMP_BIND_ARCHIVE
}
