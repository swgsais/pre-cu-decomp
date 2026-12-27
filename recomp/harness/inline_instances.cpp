// Inline members the original also holds as functions of their own. Our compiler expands them at
// every use, so the library would have no copy to pair with the original. Taking the address of
// each one makes the compiler emit it; the uses elsewhere stay expanded.
#include "clientGame/FirstClientGame.h"

#include "archive/Archive.h"
#include "archive/AutoDeltaByteStream.h"
#include "archive/AutoDeltaPackedMap.h"
#include "archive/AutoDeltaVariableCallback.h"
#include "clientGame/PlayerObject.h"
#include "clientGraphics/DynamicIndexBuffer.h"
#include "clientGraphics/DynamicVertexBuffer.h"
#include "clientGraphics/StaticShader.h"
#include "clientGraphics/StaticVertexBuffer.h"
#include "clientGraphics/SystemVertexBuffer.h"
#include "clientGraphics/VertexBufferIterator.h"
#include "sharedFoundation/ArrayList.h"
#include "sharedMath/AxialBox.h"
#include "sharedMath/Capsule.h"
#include "sharedMath/Line2d.h"
#include "sharedMath/Plane.h"
#include "sharedMath/Quaternion.h"
#include "sharedMath/Sphere.h"
#include "sharedMath/Transform.h"
#include "sharedMath/Transform2d.h"
#include "sharedMath/Vector.h"
#include "sharedMath/Vector2d.h"
#include "sharedMath/VectorArgb.h"
#include "sharedMessageDispatch/Message.h"
#include "sharedObject/Object.h"

template class Archive::AutoDeltaVariable<Crafting::CraftingStage>; // 0x006649E0..0x00664AB0
template void ArrayList<Plane>::preallocate(int, bool); // 0x00B827A0

namespace InlineInstances
{
#define KEEP(name, member) extern auto const keep_##name = member

	KEEP(getLocalFrameJ_p, &Transform::getLocalFrameJ_p);                             // 0x0040EC40
	KEEP(getLocalFrameK_p, &Transform::getLocalFrameK_p);                             // 0x0040EC60
	KEEP(magnitudeBetweenSquared, &Vector::magnitudeBetweenSquared);                  // 0x004294F0
	KEEP(cross, &Vector::cross);                                                      // 0x00435D40
	KEEP(magnitudeSquared, &Vector::magnitudeSquared);                                // 0x004AF240
	KEEP(sphereContains, static_cast<bool (Sphere::*)(Sphere const &) const>(&Sphere::contains)); // 0x004AF290
	KEEP(dot, &Vector::dot);                                                          // 0x004AF520
	KEEP(capsuleIntersectsSphere, &Capsule::intersectsSphere);                        // 0x004AF570
	KEEP(intersectsLineSegment, &Sphere::intersectsLineSegment);                      // 0x004B04A0
	KEEP(rgbIntensity, &VectorArgb::rgbIntensity);                                    // 0x00506910
	KEEP(resetRotate_l2p, &Transform::resetRotate_l2p);                               // 0x00507060
	KEEP(dynamicVertexBufferBegin, &DynamicVertexBuffer::begin);                      // 0x00508240
	KEEP(move_p, &Transform::move_p);                                                 // 0x0051E640
	KEEP(isType, &MessageDispatch::MessageBase::isType);                              // 0x0051E670
	KEEP(getDelta, &AxialBox::getDelta);                                              // 0x0053DE00
	KEEP(setPosition, static_cast<void (VertexBufferWriteIterator::*)(Vector const &)>(&VertexBufferWriteIterator::setPosition)); // 0x0057ECD0
	KEEP(setOoz, &VertexBufferWriteIterator::setOoz);                                 // 0x0057ED00
	KEEP(setColor0, static_cast<void (VertexBufferWriteIterator::*)(uint32)>(&VertexBufferWriteIterator::setColor0)); // 0x0057ED20
	KEEP(linearInterpolate, &Vector::linearInterpolate);                              // 0x005807F0
	KEEP(intersectsSphere, &Sphere::intersectsSphere);                                // 0x0059F010
	KEEP(setTextureCoordinates, static_cast<void (VertexBufferWriteIterator::*)(int, float, float)>(&VertexBufferWriteIterator::setTextureCoordinates)); // 0x0064BDB0
	KEEP(staticVertexBufferBegin, &StaticVertexBuffer::begin);                        // 0x006C8060
	KEEP(dynamicIndexBufferLock, &DynamicIndexBuffer::lock);                          // 0x007574D0
	KEEP(fetchModifiable, &StaticShader::fetchModifiable);                            // 0x0076A3D0
	KEEP(staticBeginReadOnly, &StaticVertexBuffer::beginReadOnly);                    // 0x00770070
	KEEP(staticEndReadOnly, &StaticVertexBuffer::endReadOnly);                        // 0x00770B60
	KEEP(systemBeginReadOnly, &SystemVertexBuffer::beginReadOnly);                    // 0x0077A640
	KEEP(systemEndReadOnly, &SystemVertexBuffer::endReadOnly);                        // 0x0077A670
	KEEP(setNormal, static_cast<void (VertexBufferWriteIterator::*)(Vector const &)>(&VertexBufferWriteIterator::setNormal)); // 0x007899D0
	KEEP(systemBegin, &SystemVertexBuffer::begin);                                    // 0x0078E860
	KEEP(readWriteCopy, &VertexBufferReadWriteIterator::copy);                        // 0x0079E1C0
	KEEP(staticEnd, &StaticVertexBuffer::end);                                        // 0x0079E4C0
	KEEP(reflectOutgoing, &Vector::reflectOutgoing);                                  // 0x007A5EA0
	KEEP(systemBeginWriteOnly, &SystemVertexBuffer::beginWriteOnly);                  // 0x00807ED0
	KEEP(vectorSet, &Vector::set);                                                    // 0x008099E0
	KEEP(getComplexConjugate, &Quaternion::getComplexConjugate);                      // 0x0081EE40
	KEEP(magnitudeBetweenSquared2d, &Vector2d::magnitudeBetweenSquared);              // 0x00863A70
	KEEP(midpoint, &Vector::midpoint);                                                // 0x00864420
	KEEP(move_l2d, &Transform2d::move_l);                                             // 0x00ABB180
	KEEP(move_p2d, &Transform2d::move_p);                                             // 0x00ABB1B0
	KEEP(getPosition_p2d, &Transform2d::getPosition_p);                               // 0x00ABB230
	KEEP(setPosition_p2d, static_cast<void (Transform2d::*)(Vector2d const &)>(&Transform2d::setPosition_p)); // 0x00ABB250
	KEEP(rotate_l2p2d, &Transform2d::rotate_l2p);                                     // 0x00ABB290
	KEEP(rotateTranslate_l2p2d, &Transform2d::rotateTranslate_l2p);                   // 0x00ABB2C0
	KEEP(rotate_p2l2d, &Transform2d::rotate_p2l);                                     // 0x00ABB300
	KEEP(dot2d, &Vector2d::dot);                                                      // 0x00ABB930
	KEEP(findIntersection, &Line2d::findIntersection);                                // 0x00ABB950
	KEEP(isInWorld, &Object::isInWorld);                                              // 0x00B222C0
	KEEP(setAuthoritative, &Object::setAuthoritative);                                // 0x00B222E0
	KEEP(isAuthoritative, &Object::isAuthoritative);                                  // 0x00B22300
	KEEP(isChildObject, &Object::isChildObject);                                      // 0x00B22310
	KEEP(getKill, &Object::getKill);                                                  // 0x00B22320
	KEEP(getNetworkId, &Object::getNetworkId);                                        // 0x00B23C60
	KEEP(normalize2d, static_cast<bool (Vector2d::*)()>(&Vector2d::normalize));       // 0x00B72090
	KEEP(add2d, &Vector2d::operator+);                                                // 0x00B720D0
	KEEP(subtract2d, static_cast<Vector2d const (Vector2d::*)(Vector2d const &) const>(&Vector2d::operator-)); // 0x00B720F0
	KEEP(multiply2d, &Vector2d::operator*);                                           // 0x00B72110
	KEEP(lineSet, static_cast<void (Line2d::*)(Vector2d const &, Vector2d const &)>(&Line2d::set)); // 0x00B7EAC0
	KEEP(phi, &Vector::phi);                                                          // 0x0125C320

#undef KEEP
}
