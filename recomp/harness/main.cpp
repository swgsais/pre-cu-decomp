// Recomp harness. Grows with milestone D3+: each reconstructed unit registers
// layout asserts (S2) and data-driven checks (R1) that run here.

#include <cstdio>

namespace recomp
{
	char const * targetVersion();
	char const * targetSha256();
	unsigned long targetImageBase();
	int reconstructedUnitCount();
}

static_assert(sizeof(void *) == 4, "reconstructed client layouts are x86-only");

int main()
{
	std::printf("swgclient_recomp for SwgClient_r %s\n", recomp::targetVersion());
	std::printf("target sha256 %s, image base 0x%08lX\n", recomp::targetSha256(), recomp::targetImageBase());
	std::printf("reconstructed units linked: %d\n", recomp::reconstructedUnitCount());
	return 0;
}
