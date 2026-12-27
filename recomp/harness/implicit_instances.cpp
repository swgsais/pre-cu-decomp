// Copy constructors, assignments and destructors that the compiler writes itself, plus a few small
// constructors and operators. The original holds each one as a function of its own; our compiler
// expands them at every use. Inlining is off in this file, so using one emits it.
#include "clientGame/FirstClientGame.h"

#include "clientGame/AlarmManager.h"
#include "clientGame/AlarmManager_Alarm.h"
#include "clientGame/ClientDataFile_Breakpoint.h"
#include "clientGame/ClientDataFile_DestructionSequence.h"
#include "clientGame/ClientDataFile_InterpolatedSound.h"
#include "clientGame/ClientMacroManager.h"
#include "clientUserInterface/CuiChatAvatarId.h"
#include "clientUserInterface/CuiDataDrivenPage.h"
#include "clientUserInterface/CuiInstantMessageManager.h"
#include "sharedFoundation/DynamicVariable.h"
#include "sharedFoundation/PointerDeleter.h"
#include "sharedGame/AsteroidGenerationManager.h"
#include "sharedGame/CustomizationManager.h"
#include "sharedGame/CustomizationManager_MorphParameter.h"
#include "sharedGame/HyperspaceManager.h"
#include "sharedGame/PlayerQuestData.h"
#include "sharedMath/OrientedBox.h"
#include "sharedMath/Transform.h"
#include "sharedMath/Vector.h"
#include "sharedMath/VectorArgb.h"
#include "sharedNetworkMessages/AuctionData.h"
#include "sharedNetworkMessages/CustomerServiceTicket.h"
#include "sharedNetworkMessages/MessageQueueDraftSlotsData.h"
#include "sharedNetworkMessages/MessageQueueMissionListResponseData.h"
#include "sharedNetworkMessages/ObjectMenuRequestData.h"
#include "sharedPathfinding/PathEdge.h"
#include "sharedPathfinding/PathNode.h"
#include "sharedUtility/InstallationResourceData.h"
#include "swgSharedNetworkMessages/MessageQueueCombatAction.h"
#include "swgSharedNetworkMessages/ResourceListForSurveyMessage.h"
#include "clientGame/ClientDataFile.h"
#include "clientUserInterface/CuiDragInfo.h"
#include "sharedGame/MatchMakingCharacterResult.h"
#include "sharedGame/SuiCommand.h"
#include "sharedCollision/FloorTri.h"
#include "sharedCollision/FloorLocator.h"
#include "sharedCollision/BoxTree.h"
#include "clientSkeletalAnimation/Skeleton.h"
#include "sharedNetworkMessages/ChatRoomData.h"
#include "sharedMath/Rectangle2d.h"
#include "sharedGame/WearableEntry.h"
#include "archive/AutoDeltaByteStream.h"
#include "unicodeArchive/UnicodeArchive.h"
#include "localization/StringId.h"
#include "UITypes.h"

#include <new>

#pragma inline_depth(0)

namespace ImplicitInstances
{
#define COPY(name, type) void copy_##name(void *to, type const &from) { new (to) type(from); }
#define ASSIGN(name, type) void assign_##name(type &to, type const &from) { to = from; }

	COPY(Alarm, AlarmManager::Alarm)                                           // 0x005C5830
	COPY(Breakpoint, Breakpoint)                                               // 0x0060DB80
	COPY(CuiChatAvatarId, CuiChatAvatarId)                                     // 0x00A6BD60
	COPY(MorphParameter, CustomizationManager::MorphParameter)                 // 0x00FD9530
	COPY(DestructionChildObject, DestructionSequence::DestructionChildObject)  // 0x006FE230
	COPY(ClientEffectData, DestructionSequence::ClientEffectData)              // 0x006FE090
	COPY(AmbientSoundData, DestructionSequence::AmbientSoundData)              // 0x006FE160
	COPY(InterpolatedSound, InterpolatedSound)                                 // 0x0060DA50
	COPY(DefenderData, MessageQueueCombatAction::DefenderData)                 // 0x0119C8F0
	COPY(DraftSlotsData, MessageQueueDraftSlotsData)                           // 0x00A0CF40
	COPY(DraftSlotsDataOption, MessageQueueDraftSlotsDataOption)               // 0x00B1C980
	COPY(PathEdge, PathEdge)                                                   // 0x012E0DD0
	COPY(PlayerQuestData, PlayerQuestData)                                     // 0x0066F260
	COPY(ResourceListDataItem, ResourceList_DataItem)                          // 0x0119A5F0
	COPY(InstantMessageElement, CuiInstantMessageManagerElement)               // 0x009000D0
	COPY(HyperspaceLocation, HyperspaceManager::HyperspaceLocation)            // 0x011F2D20

	ASSIGN(ItemDataDetails, Auction::ItemDataDetails)                          // 0x004CC460
	ASSIGN(CustomerServiceTicket, CustomerServiceTicket)                       // 0x005D1320
	ASSIGN(PlayerQuestData, PlayerQuestData)                                   // 0x0066AA80
	ASSIGN(ObjectMenuRequestData, ObjectMenuRequestData)                       // 0x0096E0C0
	ASSIGN(MissionListResponseData, MessageQueueMissionListResponseData)       // 0x00B15F20
	ASSIGN(InstallationResourceData, InstallationResourceData)                 // 0x00B18C70
	ASSIGN(DraftSlotsData, MessageQueueDraftSlotsData)                         // 0x00B1A220
	ASSIGN(RadialAsteroidData, AsteroidGenerationManager::RadialAsteroidData)  // 0x011F0BA0
	ASSIGN(HyperspaceLocation, HyperspaceManager::HyperspaceLocation)          // 0x011F16D0
	ASSIGN(ResourceListDataItem, ResourceList_DataItem)                        // 0x0119A720
	ASSIGN(PathNode, PathNode)                                                 // 0x012E0FE0
	ASSIGN(PathEdge, PathEdge)                                                 // 0x012E3150
	ASSIGN(DynamicVariable, DynamicVariable)                                   // 0x0140A8D0

	Vector difference(Vector const &a, Vector const &b) { return a - b; }
	Vector quotient(Vector const &a, float b) { return a / b; }                // 0x0053DD70
	void setPosition(Transform &t, float x, float y, float z) { t.setPosition_p(x, y, z); } // 0x011E58C0
	void makeVectorArgb(void *to) { new (to) VectorArgb(1.f, 1.f, 1.f, 1.f); } // 0x005301B0


	bool less(StringId const &a, StringId const &b) { return a < b; }          // 0x004B15E0
	VectorArgb scaled(VectorArgb const &a, float b) { return a * b; }          // 0x00506950
	UIPoint negative(UIPoint const &a) { return -a; }                          // 0x01167EE0
	UIPoint difference(UIPoint const &a, UIPoint const &b) { return a - b; }   // 0x01167F00
	UIPoint quotient(UIPoint const &a, UIScalar b) { return a / b; }           // 0x01167F20
}

// An explicit instantiation may name private nested classes.
template <class T> struct Destroy { static void run(T *what) { delete what; } };
template struct Destroy<Archive::AutoDeltaVariable<Crafting::CraftingStage>>; // 0x0066A810
template struct Destroy<AsteroidGenerationManager::RadialAsteroidData>; // 0x00591080
template struct Destroy<AsteroidGenerationManager::AsteroidFieldData>; // 0x011F0AA0
template struct Destroy<ChatAvatarId>; // 0x00904590
template struct Destroy<ChatRoomData>; // 0x00B0A4D0
template struct Destroy<ClientDataFile::Banner>; // 0x0060E740
template struct Destroy<ClientDataFile::DamageLevel>; // 0x0060E830
template struct Destroy<ClientDataFile::Flag>; // 0x0060E770
template struct Destroy<ClientDataFile::HardpointChildObject>; // 0x0060E7D0
template struct Destroy<ClientDataFile::InitialHardpointChildObject>; // 0x0060E800
template struct Destroy<ClientDataFile::VehicleThrusterData>; // 0x0060E680
template struct Destroy<ClientDataFile::Wearable>; // 0x0060E7A0
template struct Destroy<CuiChatAvatarId>; // 0x00A6BEA0
template struct Destroy<CuiDragInfo>; // 0x00F6C960
template struct Destroy<CustomerServiceTicket>; // 0x005CF950
template struct Destroy<CustomizationManager::Customization>; // 0x00FD96E0
template struct Destroy<HyperspaceManager::HyperspaceLocation>; // 0x011F5C30
template struct Destroy<MessageQueueDraftSlotsData>; // 0x006BE2D0
template struct Destroy<MessageQueueDraftSlotsDataOption>; // 0x006BE2A0
template struct Destroy<MessageQueueMissionListResponseData>; // 0x00B16130
template struct Destroy<ObjectMenuRequestData>; // 0x00970340
template struct Destroy<Quaternion>; // 0x007D85E0
template struct Destroy<Rectangle2d>; // 0x0084CA90
template struct Destroy<StringId>; // 0x007228C0
template struct Destroy<SuiCommand>; // 0x00A48A30
template struct Destroy<FloorTri>; // 0x0127B000
template struct Destroy<FloorLocator>; // 0x01268F60
template struct Destroy<MatchMakingCharacterResult>; // 0x00636C00
template struct Destroy<BoxTreeNode>; // 0x01292BD0
template struct Destroy<Skeleton>; // 0x007CE620
template struct Destroy<WearableEntry>; // 0x00450920
template struct Destroy<CuiDataDrivenPage::SubscribedProperty>; // 0x00A82540
template struct Destroy<GlowData>; // 0x0060E650
template struct Destroy<ContrailData>; // 0x0060E6E0
