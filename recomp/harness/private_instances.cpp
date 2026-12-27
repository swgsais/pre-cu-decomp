// Inline members again, for the ones that are private to their class. An explicit instantiation
// may name them; the static member then holds the address, so the compiler has to emit the function.
#include "clientGame/FirstClientGame.h"

#include "archive/Archive.h"
#include "archive/AutoDeltaByteStream.h"
#include "archive/AutoDeltaPackedMap.h"
#include "clientGame/CreatureObject.h"
#include "clientGame/PlayerObject.h"
#include "clientGame/GroupObject.h"
#include "clientGame/ClientMacroManager.h"
#include "clientGraphics/VertexBufferIterator.h"
#include "clientObject/DetailAppearance.h"
#include "clientUserInterface/CuiChatAvatarId.h"
#include "sharedMath/Sphere.h"
#include "sharedFoundation/Misc.h"
#include "sharedNetworkMessages/SuiCreatePageCommand.h"
#include "swgSharedNetworkMessages/MessageQueueCombatDamage.h"
#include "UILowerString.h"
#include "UICanvas.h"
#include "UnicodeUtils.h"

#include <new>

namespace InlineInstances
{
	template <class Type, Type Member> struct Private { static Type const volatile address; };
	template <class Type, Type Member> Type const volatile Private<Type, Member>::address = Member;
}

#define KEEP_PRIVATE(type, member) template struct InlineInstances::Private<type, member>

KEEP_PRIVATE(void (CreatureObject::*)(int16), &CreatureObject::setLevel);                                        // 0x00437FD0
KEEP_PRIVATE(void (Archive::AutoDeltaVariableBase::*)(), &Archive::AutoDeltaVariableBase::touch);                // 0x0043E860
KEEP_PRIVATE(size_t (*)(Unicode::String const &, size_t, Unicode::unicode_char_t const *), &Unicode::skipWhitespace); // 0x0046E0F0
KEEP_PRIVATE(void (VertexBufferBaseIterator::*)(), &VertexBufferBaseIterator::increment);                        // 0x00508230
KEEP_PRIVATE(VertexBufferReadIterator (VertexBufferReadIterator::*)(int) const, &VertexBufferReadIterator::operator+); // 0x00770030
KEEP_PRIVATE(void (DetailAppearance::*)(bool), &DetailAppearance::setUserControlled);                            // 0x007881C0
KEEP_PRIVATE(void (DetailAppearance::*)(), &DetailAppearance::toggleUserControlled);                             // 0x007881D0
KEEP_PRIVATE(bool (PlayerObject::*)() const, &PlayerObject::isNormalPlayer);                                     // 0x00660A60
KEEP_PRIVATE(float const (*)(float const &, float const &, float const &), &clamp<float>);                       // 0x004AF640
KEEP_PRIVATE(unsigned int const (*)(unsigned int const &, unsigned int const &, unsigned int const &), &clamp<unsigned int>); // 0x00860BB0

#pragma inline_depth(0)
namespace InlineInstances
{
	void keepMoreConstructors(void * p, Vector const & v, VertexBufferReadIterator const & r, VertexBufferWriteIterator const & w, UILowerString const & l, std::string const & s, UICanvasState const & c, GroupObject::ShipMemberData const & g, SuiCreatePage_Command const & u, ClientMacroManager::Data const & m, CuiChatAvatarId const & a);

	void keepMoreConstructors(void * const p, Vector const & v, VertexBufferReadIterator const & r, VertexBufferWriteIterator const & w, UILowerString const & l, std::string const & s, UICanvasState const & c, GroupObject::ShipMemberData const & g, SuiCreatePage_Command const & u, ClientMacroManager::Data const & m, CuiChatAvatarId const & a)
	{
		new (p) Sphere(v, 1.0f);                    // 0x004AE070
		new (p) VertexBufferReadIterator(r);        // base copy: 0x006C8000
		new (p) VertexBufferWriteIterator(w);       // 0x00854910
		new (p) UILowerString(l);                   // 0x009D7AA0
		new (p) UILowerString("x");                 // 0x00CA6810
		new (p) UILowerString(s);                   // 0x010EDD00
		new (p) UICanvasState(c);                   // 0x010F2590
		new (p) GroupObject::ShipMemberData(g);     // 0x0067CFE0
		new (p) SuiCreatePage_Command(u);           // 0x00B03B10
		*static_cast<ClientMacroManager::Data *>(p) = m; // 0x006A59E0
		*static_cast<CuiChatAvatarId *>(p) = a;     // 0x00A6C1F0
	}
}
#pragma inline_depth()
