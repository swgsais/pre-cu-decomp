// Recomp identity: ties every build of the reconstructed units to the locked
// target, so artifacts can never be confused between client versions.
// Values are generated into recomp/include/recomp_target.h by
// tools/python/recomp_plan.py from config/target.lock.json.

#include "recomp_target.h"

namespace recomp
{
	char const * targetVersion() { return RECOMP_TARGET_VERSION; }
	char const * targetSha256() { return RECOMP_TARGET_SHA256; }
	unsigned long targetImageBase() { return RECOMP_TARGET_IMAGE_BASE; }
	int reconstructedUnitCount() { return RECOMP_UNIT_COUNT; }
}
