#include "clientGame/FirstClientGame.h"
#include "archive/Archive.h"
#include "archive/AutoByteStream.h"
#include "archive/AutoDeltaByteStream.h"
#include "archive/AutoDeltaMap.h"
#include "archive/AutoDeltaPackedMap.h"
#include "archive/AutoDeltaVector.h"
#include "archive/AutoDeltaSet.h"
#include "sharedTerrain/AffectorRiver.h"
#include "archive/Archive.h"
#include "sharedTerrain/Array2d.h"
#include "sharedFoundation/ArrayList.h"
#include "archive/AutoDeltaMap.h"
#include "archive/AutoDeltaPackedMap.h"
#include "archive/AutoDeltaSet.h"
#include "archive/AutoDeltaVariableCallback.h"
#include "archive/AutoDeltaVector.h"
#include "sharedFoundation/BitArray.h"
#include "archive/ByteStream.h"
#include "sharedObject/CachedNetworkId.h"
#include "sharedNetworkMessages/ChatAvatarId.h"
#include "sharedNetworkMessages/ChatPersistentMessageToClientData.h"
#include "sharedNetworkMessages/ChatRoomData.h"
#include "clientGame/ClientDataFile.h"
#include "clientGame/ClientInstallationSynchronizedUi.h"
#include "clientGame/ClientManufactureSchematicSynchronizedUi.h"
#include "clientGame/ClientMissionObject.h"
#include "clientGame/ClientObject.h"
#include "clientTerrain/ClientProceduralTerrainAppearance.h"
#include "clientGame/ClientWaypointObject.h"
#include "sharedNetwork/Connection.h"
#include "clientGame/CreatureObject.h"
#include "sharedNetworkMessages/CustomerServiceCategory.h"
#include "sharedNetworkMessages/CustomerServiceComment.h"
#include "sharedNetworkMessages/CustomerServiceSearchResult.h"
#include "sharedNetworkMessages/CustomerServiceTicket.h"
#include "sharedFoundation/DataResourceList.h"
#include "sharedFoundation/DynamicVariable.h"
#include "sharedTerrain/EnvironmentGroup.h"
#include "sharedNetworkMessages/EnvironmentalHitData.h"
#include "sharedCollision/FloorMesh.h"
#include "sharedTerrain/FloraGroup.h"
#include "sharedNetworkMessages/GenericValueTypeMessage.h"
#include "clientGame/GroupObject.h"
#include "clientGame/GuildObject.h"
#include "sharedUtility/InstallationResourceData.h"
#include "sharedUtility/Location.h"
#include "clientGame/ManufactureSchematicObject.h"
#include "sharedNetworkMessages/MapLocation.h"
#include "sharedGame/MatchMakingCharacterResult.h"
#include "sharedGame/MatchMakingId.h"
#include "sharedObject/MemoryBlockManagedObject.h"
#include "sharedNetworkMessages/MessageQueueGenericValueType.h"
#include "sharedNetworkMessages/NebulaLightningData.h"
#include "sharedNetworkMessages/NebulaLightningHitData.h"
#include "sharedFoundation/NetworkId.h"
#include "sharedObject/Object.h"
#include "sharedObject/ObjectTemplate.h"
#include "sharedGame/OutOfBand.h"
#include "sharedUtility/PackedPosition.h"
#include "sharedUtility/PackedRotationRate.h"
#include "sharedUtility/PackedTransform.h"
#include "sharedUtility/PackedVelocity.h"
#include "clientParticle/ParticleAttachment.h"
#include "sharedMath/Plane.h"
#include "clientGame/PlayerObject.h"
#include "sharedGame/PlayerQuestData.h"
#include "sharedGame/ProsePackage.h"
#include "sharedTerrain/RadialGroup.h"
#include "sharedTerrain/ShaderGroup.h"
#include "sharedNetworkMessages/ShipDamageMessage.h"
#include "clientGame/ShipObject.h"
#include "sharedSkillSystem/SkillObject.h"
#include "sharedMath/Sphere.h"
#include "sharedUtility/StartingLocationData.h"
#include "localization/StringId.h"
#include "sharedGame/SuiPageData.h"
#include "clientGame/TangibleObject.h"
#include "sharedMath/Transform.h"
#include "sharedMath/Vector.h"
#include "sharedMath/Vector2d.h"
#include "sharedFoundation/Watcher.h"
#include "sharedGame/Waypoint.h"
#include "sharedGame/WearableEntry.h"
#include "sharedNetworkMessages/CustomerServiceSearchResultArchive.h"
#include "sharedFoundation/NetworkIdArchive.h"
#include "sharedUtility/InstallationResourceDataArchive.h"
#include "sharedGame/SuiPageDataArchive.h"
#include "sharedNetworkMessages/CustomerServiceCommentArchive.h"
#include "sharedUtility/LocationArchive.h"
#include "sharedNetworkMessages/CustomerServiceCategoryArchive.h"
#include "sharedSkillSystem/SkillObjectArchive.h"
#include "sharedNetworkMessages/MapLocationArchive.h"
#include "sharedNetworkMessages/ChatRoomDataArchive.h"
#include "sharedNetworkMessages/ChatPersistentMessageToClientDataArchive.h"
#include "sharedUtility/StartingLocationDataArchive.h"
#include "sharedMathArchive/TransformArchive.h"
#include "sharedGame/ProsePackageArchive.h"
#include "sharedNetworkMessages/CustomerServiceTicketArchive.h"
#include "sharedNetworkMessages/ShipDamageMessageArchive.h"
#include "localizationArchive/StringIdArchive.h"
#include "sharedNetworkMessages/ChatAvatarIdArchive.h"
#include "sharedObject/CachedNetworkIdArchive.h"
#include "sharedMathArchive/SphereArchive.h"
#include "sharedMathArchive/VectorArchive.h"

template class Archive::AutoArray<ChatAvatarId>;
template class Archive::AutoArray<ChatRoomData>;
template class Archive::AutoArray<CustomerServiceCategory>;
template class Archive::AutoArray<CustomerServiceComment>;
template class Archive::AutoArray<CustomerServiceSearchResult>;
template class Archive::AutoArray<CustomerServiceTicket>;
template class Archive::AutoArray<InstallationResourceData>;
template class Archive::AutoArray<MapLocation>;
template class Archive::AutoArray<NetworkId>;
template class Archive::AutoArray<Vector>;
template class Archive::AutoArray<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> > >;
template class Archive::AutoArray<_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> > >;
template class Archive::AutoArray<_STL::pair<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> > > >;
template class Archive::AutoArray<_STL::pair<_STL::pair<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> > >,_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> > > >;
template class Archive::AutoArray<bool>;
template class Archive::AutoArray<float>;
template class Archive::AutoArray<int>;
template class Archive::AutoArray<unsigned char>;
template class Archive::AutoDeltaMap<NetworkId,Waypoint,PlayerObject>;
template class Archive::AutoDeltaMap<StringId,float,Archive::DefaultObjectType>;
template class Archive::AutoDeltaMap<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,DynamicVariable,Archive::DefaultObjectType>;
template class Archive::AutoDeltaMap<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,_STL::pair<int,int>,CreatureObject>;
template class Archive::AutoDeltaMap<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,int,PlayerObject>;
template class Archive::AutoDeltaMap<int,NetworkId,Archive::DefaultObjectType>;
template class Archive::AutoDeltaMap<int,_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> >,Archive::DefaultObjectType>;
template class Archive::AutoDeltaMap<int,float,Archive::DefaultObjectType>;
template class Archive::AutoDeltaMap<int,int,Archive::DefaultObjectType>;
template class Archive::AutoDeltaMap<int,unsigned long,Archive::DefaultObjectType>;
template class Archive::AutoDeltaMap<int,unsigned long,ShipObject>;
template class Archive::AutoDeltaMap<unsigned long,PlayerQuestData,PlayerObject>;
template class Archive::AutoDeltaPackedMap<int,NetworkId,Archive::DefaultObjectType>;
template class Archive::AutoDeltaPackedMap<int,_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> >,Archive::DefaultObjectType>;
template class Archive::AutoDeltaPackedMap<int,float,Archive::DefaultObjectType>;
template class Archive::AutoDeltaPackedMap<int,int,Archive::DefaultObjectType>;
template class Archive::AutoDeltaPackedMap<int,unsigned long,Archive::DefaultObjectType>;
template class Archive::AutoDeltaPackedMap<unsigned long,PlayerQuestData,PlayerObject>;
template class Archive::AutoDeltaPackedMap<unsigned long,PlayerQuestData>;
template class Archive::AutoDeltaSet<SkillObject const*,CreatureObject>;
template class Archive::AutoDeltaSet<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,GuildObject>;
template class Archive::AutoDeltaSet<_STL::pair<NetworkId,NetworkId>,CreatureObject>;
template class Archive::AutoDeltaSet<int,Archive::DefaultObjectType>;
template class Archive::AutoDeltaVariable<BitArray>;
template class Archive::AutoDeltaVariable<CachedNetworkId>;
template class Archive::AutoDeltaVariable<Crafting::CraftingStage>;
template class Archive::AutoDeltaVariable<Location>;
template class Archive::AutoDeltaVariable<MatchMakingId>;
template class Archive::AutoDeltaVariable<NetworkId>;
template class Archive::AutoDeltaVariable<StringId>;
template class Archive::AutoDeltaVariable<SuiPageData>;
template class Archive::AutoDeltaVariable<Vector>;
template class Archive::AutoDeltaVariable<Waypoint>;
template class Archive::AutoDeltaVariable<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> > >;
template class Archive::AutoDeltaVariable<_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> > >;
template class Archive::AutoDeltaVariable<_STL::pair<NetworkId,NetworkId> >;
template class Archive::AutoDeltaVariable<bool>;
template class Archive::AutoDeltaVariable<float>;
template class Archive::AutoDeltaVariable<int>;
template class Archive::AutoDeltaVariable<short>;
template class Archive::AutoDeltaVariable<signed char>;
template class Archive::AutoDeltaVariable<unsigned __int64>;
template class Archive::AutoDeltaVariable<unsigned char>;
template class Archive::AutoDeltaVariable<unsigned int>;
template class Archive::AutoDeltaVariable<unsigned long>;
template class Archive::AutoDeltaVariable<unsigned short>;
template class Archive::AutoDeltaVariableCallback<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,ManufactureSchematicObject::Callbacks::AppearanceDataCallback<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> > >,ManufactureSchematicObject>;
template class Archive::AutoDeltaVariableCallback<bool,ClientManufactureSchematicSynchronizedUi::Callbacks::DefaultCallback<ClientManufactureSchematicSynchronizedUi::Messages::Ready,bool>,ClientManufactureSchematicSynchronizedUi>;
template class Archive::AutoDeltaVariableCallback<int,PlayerObject::Callbacks::JediStateChanged,PlayerObject>;
template class Archive::AutoDeltaVariableCallback<signed char,ClientInstallationSynchronizedUi::Callbacks::DefaultCallback<ClientInstallationSynchronizedUi::Messages::Condition,signed char>,ClientInstallationSynchronizedUi>;
template class Archive::AutoDeltaVariableCallback<signed char,CreatureObject::Callbacks::DefaultCallback<CreatureObject::Messages::ServerPostureChanged,signed char>,CreatureObject>;
template class Archive::AutoDeltaVariableCallback<signed char,CreatureObject::Callbacks::DefaultCallback<CreatureObject::Messages::VisualPostureChanged,signed char>,CreatureObject>;
template class Archive::AutoDeltaVariableCallback<unsigned char,ClientManufactureSchematicSynchronizedUi::Callbacks::DefaultCallback<ClientManufactureSchematicSynchronizedUi::Messages::Customization,unsigned char>,ClientManufactureSchematicSynchronizedUi>;
template class Archive::AutoDeltaVariableCallback<unsigned long,GroupObject::Callbacks::FormationNameCrcChanged,GroupObject>;
template class Archive::AutoDeltaVariableCallback<unsigned long,GroupObject::Callbacks::LootRuleChanged,GroupObject>;
template class Archive::AutoDeltaVariableCallback<unsigned long,ManufactureSchematicObject::Callbacks::DefaultCallback<unsigned long>,ManufactureSchematicObject>;
template class Archive::AutoDeltaVector<CachedNetworkId,Archive::DefaultObjectType>;
template class Archive::AutoDeltaVector<NetworkId,ClientInstallationSynchronizedUi>;
template class Archive::AutoDeltaVector<StringId,Archive::DefaultObjectType>;
template class Archive::AutoDeltaVector<WearableEntry,CreatureObject>;
template class Archive::AutoDeltaVector<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,Archive::DefaultObjectType>;
template class Archive::AutoDeltaVector<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,ClientInstallationSynchronizedUi>;
template class Archive::AutoDeltaVector<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,PlayerObject>;
template class Archive::AutoDeltaVector<_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> >,Archive::DefaultObjectType>;
template class Archive::AutoDeltaVector<_STL::pair<NetworkId,_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> > >,GroupObject>;
template class Archive::AutoDeltaVector<_STL::pair<NetworkId,float>,Archive::DefaultObjectType>;
template class Archive::AutoDeltaVector<_STL::pair<NetworkId,int>,GroupObject>;
template class Archive::AutoDeltaVector<_STL::pair<unsigned long,unsigned long>,PlayerObject>;
template class Archive::AutoDeltaVector<_STL::vector<NetworkId,_STL::allocator<NetworkId> >,ClientManufactureSchematicSynchronizedUi>;
template class Archive::AutoDeltaVector<_STL::vector<int,_STL::allocator<int> >,Archive::DefaultObjectType>;
template class Archive::AutoDeltaVector<float,Archive::DefaultObjectType>;
template class Archive::AutoDeltaVector<int,Archive::DefaultObjectType>;
template class Archive::AutoDeltaVector<int,CreatureObject>;
template class Archive::AutoVariable<Archive::ByteStream>;
template class Archive::AutoVariable<ChatAvatarId>;
template class Archive::AutoVariable<ChatPersistentMessageToClientData>;
template class Archive::AutoVariable<ChatRoomData>;
template class Archive::AutoVariable<NebulaLightningData>;
template class Archive::AutoVariable<NetworkId>;
template class Archive::AutoVariable<PackedPosition>;
template class Archive::AutoVariable<PackedRotationRate>;
template class Archive::AutoVariable<PackedTransform>;
template class Archive::AutoVariable<PackedVelocity>;
template class Archive::AutoVariable<ProsePackage>;
template class Archive::AutoVariable<StringId>;
template class Archive::AutoVariable<Transform>;
template class Archive::AutoVariable<Vector>;
template class Archive::AutoVariable<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> > >;
template class Archive::AutoVariable<_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> > >;
template class Archive::AutoVariable<_STL::pair<NetworkId,_STL::pair<_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> >,unsigned long> > >;
template class Archive::AutoVariable<_STL::pair<NetworkId,bool> >;
template class Archive::AutoVariable<_STL::pair<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,_STL::map<int,_STL::map<int,StringId,_STL::less<int>,_STL::allocator<_STL::pair<int const,StringId> > >,_STL::less<int>,_STL::allocator<_STL::pair<int const,_STL::map<int,StringId,_STL::less<int>,_STL::allocator<_STL::pair<int const,StringId> > > > > > > >;
template class Archive::AutoVariable<_STL::pair<int,_STL::pair<NetworkId,_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> > > > >;
template class Archive::AutoVariable<_STL::pair<int,int> >;
template class Archive::AutoVariable<__int64>;
template class Archive::AutoVariable<bool>;
template class Archive::AutoVariable<float>;
template class Archive::AutoVariable<int>;
template class Archive::AutoVariable<long>;
template class Archive::AutoVariable<short>;
template class Archive::AutoVariable<signed char>;
template class Archive::AutoVariable<unsigned __int64>;
template class Archive::AutoVariable<unsigned char>;
template class Archive::AutoVariable<unsigned int>;
template class Archive::AutoVariable<unsigned long>;
template class Archive::AutoVariable<unsigned short>;
template class Array2d<EnvironmentGroup::Info>;
template class Array2d<FloraGroup::Info>;
template class Array2d<RadialGroup::Info>;
template class Array2d<ShaderGroup::Info>;
template class Array2d<Vector>;
template class ArrayList<EnvironmentGroup::Family*>;
template class ArrayList<FloraGroup::Family*>;
template class ArrayList<RadialGroup::Family*>;
template class ArrayList<ShaderGroup::Family*>;
template class ArrayList<Vector2d>;
template class ArrayList<Vector>;
template class ArrayList<float>;
template class ConstWatcher<ClientMissionObject>;
template class ConstWatcher<ClientWaypointObject>;
template class ConstWatcher<CreatureObject>;
template class ConstWatcher<Object>;
template class DataResourceList<ClientDataFile>;
template class DataResourceList<FloorMesh>;
template class DataResourceList<ObjectTemplate>;
template class GenericValueTypeMessage<_STL::pair<NetworkId,_STL::pair<_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> >,unsigned long> > >;
template class GenericValueTypeMessage<_STL::pair<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,_STL::map<int,_STL::map<int,StringId,_STL::less<int>,_STL::allocator<_STL::pair<int const,StringId> > >,_STL::less<int>,_STL::allocator<_STL::pair<int const,_STL::map<int,StringId,_STL::less<int>,_STL::allocator<_STL::pair<int const,StringId> > > > > > > >;
template class GenericValueTypeMessage<_STL::pair<int,int> >;
template class GenericValueTypeMessage<bool>;
template class MessageQueueGenericValueType<EnvironmentalHitData>;
template class MessageQueueGenericValueType<NebulaLightningHitData>;
template class MessageQueueGenericValueType<NetworkId>;
template class MessageQueueGenericValueType<ShipDamageMessage>;
template class MessageQueueGenericValueType<StringId>;
template class MessageQueueGenericValueType<_STL::pair<NetworkId,_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> > > >;
template class MessageQueueGenericValueType<_STL::pair<NetworkId,_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> > > >;
template class MessageQueueGenericValueType<_STL::pair<NetworkId,_STL::pair<int,_STL::pair<float,int> > > >;
template class MessageQueueGenericValueType<_STL::pair<NetworkId,_STL::pair<int,float> > >;
template class MessageQueueGenericValueType<_STL::pair<NetworkId,_STL::vector<NetworkId,_STL::allocator<NetworkId> > > >;
template class MessageQueueGenericValueType<_STL::pair<NetworkId,bool> >;
template class MessageQueueGenericValueType<_STL::pair<NetworkId,unsigned long> >;
template class MessageQueueGenericValueType<_STL::pair<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,Vector> >;
template class MessageQueueGenericValueType<_STL::pair<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,bool> >;
template class MessageQueueGenericValueType<_STL::pair<_STL::pair<StringId,ProsePackage>,_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> > > >;
template class MessageQueueGenericValueType<_STL::pair<int,float> >;
template class MessageQueueGenericValueType<_STL::pair<int,int> >;
template class MessageQueueGenericValueType<_STL::pair<unsigned long,float> >;
template class MessageQueueGenericValueType<_STL::pair<unsigned long,unsigned long> >;
template class MessageQueueGenericValueType<_STL::vector<MatchMakingCharacterResult,_STL::allocator<MatchMakingCharacterResult> > >;
template class MessageQueueGenericValueType<_STL::vector<Sphere,_STL::allocator<Sphere> > >;
template class MessageQueueGenericValueType<_STL::vector<_STL::pair<NetworkId,_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> > >,_STL::allocator<_STL::pair<NetworkId,_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> > > > > >;
template class MessageQueueGenericValueType<_STL::vector<_STL::pair<StartingLocationData,bool>,_STL::allocator<_STL::pair<StartingLocationData,bool> > > >;
template class MessageQueueGenericValueType<bool>;
template class MessageQueueGenericValueType<signed char>;
template class MessageQueueGenericValueType<unsigned long>;
template class OutOfBand<WaypointDataBase>;
template class OutOfBand<_STL::vector<_STL::pair<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> > >,_STL::allocator<_STL::pair<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,_STL::basic_string<unsigned short,_STL::char_traits<unsigned short>,_STL::allocator<unsigned short> > > > > >;
template class TemplateBase<ObjectTemplate*,ObjectTemplate*>;
template class TemplateBase<StringIdParamData,StringIdParamData>;
template class TemplateBase<TriggerVolumeParamData,TriggerVolumeParamData>;
template class TemplateBase<VectorParamData,VectorParamData const&>;
template class TemplateBase<_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> >,_STL::basic_string<char,_STL::char_traits<char>,_STL::allocator<char> > const&>;
template class TemplateBase<float,float>;
template class TemplateBase<int,int>;
template class Watcher<ClientMissionObject>;
template class Watcher<ClientObject>;
template class Watcher<ClientWaypointObject>;
template class Watcher<Connection>;
template class Watcher<CreatureObject>;
template class Watcher<MemoryBlockManagedObject>;
template class Watcher<Object>;
template class Watcher<ParticleAttachment>;
template class Watcher<TangibleObject>;
