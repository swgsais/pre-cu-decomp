// Deleting destructors of classes without a virtual destructor. The original's compiler makes one for
// every class that is deleted or ended in a container; ours expands it. Inlining is off in this file,
// so `delete` emits it. An explicit instantiation may name private nested classes.
#include "clientGame/FirstClientGame.h"

#include "clientGame/ClientDataFile.h"
#include "clientGame/ClientDataFile_Banner.h"
#include "clientGame/ClientDataFile_ContrailData.h"
#include "clientGame/ClientDataFile_Flag.h"
#include "clientGame/ClientDataFile_GlowData.h"
#include "clientGame/ClientDataFile_HardpointChildObject.h"
#include "clientGame/ClientDataFile_InitialHardpointChildObject.h"
#include "clientGame/ClientDataFile_VehicleThrusterData.h"
#include "clientGame/ClientDataFile_Wearable.h"
#include "clientGame/ZoneMapObject.h"
#include "clientParticle/ParticleAttachmentDescription.h"
#include "clientParticle/ParticleEmitterDescription.h"
#include "clientTerrain/ClientProceduralTerrainAppearance.h"
#include "sharedFoundation/ArrayList.h"
#include "sharedInputMap/InputMap.h"
#include "sharedMath/Plane.h"
#include "sharedMath/Quaternion.h"
#include "sharedMath/Vector.h"
#include "sharedTerrain/Array2d.h"
#include "sharedTerrain/FloraGroup.h"
#include "sharedTerrain/RadialGroup.h"
#include "sharedTerrain/ShaderGroup.h"
#include "UILoaderToken.h"

#include <string>
#include <utility>

class SoundTemplate;

#pragma inline_depth(0)

namespace DeletingInstances
{
	template <class Type> struct Deleting
	{
		static void run(Type * const object) { delete object; }
	};
}

#define DELETING(type) template struct DeletingInstances::Deleting<type>

DELETING(ZoneMapObject::ObjectData);                           // 0x0057D5D0
DELETING(GlowData);                                            // 0x0060E650
DELETING(ClientDataFile::VehicleThrusterData);                 // 0x0060E680
DELETING(ContrailData);                                        // 0x0060E6E0
DELETING(ClientDataFile::Banner);                              // 0x0060E740
DELETING(ClientDataFile::Flag);                                // 0x0060E770
DELETING(ClientDataFile::Wearable);                            // 0x0060E7A0
DELETING(ClientDataFile::HardpointChildObject);                // 0x0060E7D0
DELETING(ClientDataFile::InitialHardpointChildObject);         // 0x0060E800
DELETING(ParticleAttachmentDescription);                       // 0x007C0100
DELETING(ParticleEmitterDescription);                          // 0x007C5D00
DELETING(Quaternion);                                          // 0x007D85E0
DELETING(ClientProceduralTerrainAppearance::ChunkRequestInfo); // 0x0084CAB0
DELETING(InputMap::CommandBindInfoSet);                        // 0x00AAE930
DELETING(FloraGroup::FamilyChildData);                         // 0x00B69060
DELETING(ShaderGroup::FamilyChildData);                        // 0x00B6B6E0
DELETING(RadialGroup::FamilyChildData);                        // 0x00B6D420
DELETING(ArrayList<Vector>);                                   // 0x00B8D060
DELETING(ArrayList<Plane>);                                    // 0x00B8D0A0
DELETING(Array2d<ShaderGroup::Info>);                         // 0x00B8D0E0
typedef std::pair<std::string, SoundTemplate const *> SoundTemplatePair;
DELETING(SoundTemplatePair);                                   // 0x009A5680
DELETING(UILoaderToken);                                       // 0x01166490
