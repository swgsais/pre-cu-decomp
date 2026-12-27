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
#include "unicodeArchive/UnicodeArchive.h"
#include "sharedFoundation/DynamicVariable.h"
#include "sharedMath/Sphere.h"
#include "sharedMathArchive/SphereArchive.h"
#include "sharedFoundation/NetworkId.h"
#include "sharedFoundation/NetworkIdArchive.h"
#include "sharedGame/MatchMakingId.h"
#include "sharedGame/PlayerQuestData.h"
#include "sharedGame/ProsePackage.h"
#include "sharedGame/ProsePackageArchive.h"
#include "sharedGame/SuiCommand.h"
#include "sharedGame/SuiCommandArchive.h"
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
#include "sharedNetworkMessages/MessageQueueDraftSlotsData.h"
#include "sharedNetworkMessages/MessageQueueDraftSlotsDataArchive.h"
#include "sharedNetworkMessages/MessageQueueMissionCreateRequestData.h"
#include "sharedNetworkMessages/MessageQueueMissionCreateRequestDataArchive.h"
#include "sharedNetworkMessages/MessageQueueMissionDetailsResponseData.h"
#include "sharedNetworkMessages/MessageQueueMissionDetailsResponseDataArchive.h"
#include "sharedNetworkMessages/MessageQueueMissionGenericRequest.h"
#include "sharedNetworkMessages/MessageQueueMissionGenericRequestArchive.h"
#include "sharedNetworkMessages/MessageQueueMissionGenericResponse.h"
#include "sharedNetworkMessages/MessageQueueMissionGenericResponseArchive.h"
#include "sharedNetworkMessages/MessageQueueMissionListResponse.h"
#include "sharedNetworkMessages/MessageQueueMissionListResponseArchive.h"
#include "sharedNetworkMessages/NebulaLightningData.h"
#include "sharedUtility/Location.h"
#include "sharedUtility/LocationArchive.h"
#include "sharedUtility/InstallationResourceData.h"
#include "sharedUtility/PackedArchive.h"
#include "sharedUtility/StartingLocationData.h"
#include "sharedUtility/StartingLocationDataArchive.h"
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
	RECOMP_BIND_ARCHIVE(MessageQueueDraftSlotsData)
	RECOMP_BIND_ARCHIVE(MessageQueueMissionCreateRequestData)
	RECOMP_BIND_ARCHIVE(MessageQueueMissionDetailsResponseData)
	RECOMP_BIND_ARCHIVE(SuiCommand)
	RECOMP_BIND_ARCHIVE(StartingLocationData)
	RECOMP_BIND_ARCHIVE(Sphere)
	RECOMP_BIND_ARCHIVE(DynamicVariable)
	RECOMP_BIND_ARCHIVE(PlayerQuestData)

	// Plain types: the target copies the bytes in place.
#define RECOMP_BIND_ARCHIVE_RAW(T) \
	template <> void get<T >(ReadIterator *s, T &v) { s->get(&v, sizeof(T)); } \
	template <> void put<T >(ByteStream *s, const T &v) { s->put(&v, sizeof(T)); }

	RECOMP_BIND_ARCHIVE_RAW(char)
	RECOMP_BIND_ARCHIVE_RAW(unsigned char)
	RECOMP_BIND_ARCHIVE_RAW(unsigned int)
#undef RECOMP_BIND_ARCHIVE_RAW

	template <> void get<bool>(ReadIterator &s, bool &v) { s.get(&v, 1); }
	template <> void put<bool>(ByteStream &s, const bool &v) { s.put(&v, 1); }

	// These call the pointer form of Archive.h, which is not a template.
	template <> void get<std::string>(ReadIterator *s, std::string &v) { void (*f)(ReadIterator *, std::string &) = &Archive::get; f(s, v); }
	template <> void put<std::string>(ByteStream *s, const std::string &v) { void (*f)(ByteStream *, const std::string &) = &Archive::put; f(s, v); }


	// UnicodeArchive.h declares the pointer form itself.
	template <> void get<Unicode::String>(ReadIterator *s, Unicode::String &v) { void (*f)(ReadIterator *, Unicode::String &) = &Archive::get; f(s, v); }
	template <> void put<Unicode::String>(ByteStream *s, const Unicode::String &v) { void (*f)(ByteStream *, const Unicode::String &) = &Archive::put; f(s, v); }

	// StringId declares the pointer form itself.
	template <> void get<StringId>(ReadIterator *s, StringId &v) { void (*f)(ReadIterator *, StringId &) = &Archive::get; f(s, v); }
	template <> void put<StringId>(ByteStream *s, const StringId &v) { void (*f)(ByteStream *, const StringId &) = &Archive::put; f(s, v); }

#undef RECOMP_BIND_ARCHIVE
}

// Included here because its inline functions use the NetworkId bindings above.
#include "sharedUtility/InstallationResourceDataArchive.h"

namespace Archive
{
	template <> void get<AutoArray<InstallationResourceData> >(ReadIterator *s, AutoArray<InstallationResourceData> &v) { v.unpack(s); }
	template <> void put<AutoArray<InstallationResourceData> >(ByteStream *s, const AutoArray<InstallationResourceData> &v) { v.pack(s); }
}
