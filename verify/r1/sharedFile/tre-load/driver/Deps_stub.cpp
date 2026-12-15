// Deps_stub.cpp — small link stubs for the R1 TRE-load driver.
//
// Two reconstructed units reference a couple of symbols whose full units are
// either not reconstructed (MemoryManager) or not worth pulling in for the
// TRE-load path (FloatingPointUnit's FPU control word, used by Report.cpp's
// crash-state save/restore):
//
//   MemoryManager::getLimit()          — ZlibCompressor::install() reads it to
//                                        size the compression pool. The driver
//                                        is single-threaded, so
//                                        `numberOfParallelThreads <= 1`
//                                        short-circuits the check; the return
//                                        value does not affect the pool. 0
//                                        matches "MemoryManager not installed".
//   FloatingPointUnit::getControlWord /
//   FloatingPointUnit::setControlWord  — Report.cpp saves/restores the FPU
//                                        control word around crash logging.
//                                        0x037F is the x86 default (all
//                                        exceptions masked, double precision,
//                                        round-to-nearest); set is a no-op.
//
// These are dead or neutral for the TRE-load path; they exist to satisfy the
// linker without compiling the full MemoryManager / FloatingPointUnit units.

#include "sharedFile/FirstSharedFile.h"   // pulls in windows.h (WORD) + size_t etc.
#include "sharedMemoryManager/MemoryManager.h"
#include "sharedFoundation/FloatingPointUnit.h"

int MemoryManager::getLimit()
{
	return 0;   // not installed; ZlibCompressor::install short-circuits anyway
}

WORD FloatingPointUnit::getControlWord(void)
{
	return (WORD)0x037F;   // x86 default FPU control word
}

void FloatingPointUnit::setControlWord(WORD /*controlWord*/)
{
	// no-op: the driver does not change the FPU control word
}