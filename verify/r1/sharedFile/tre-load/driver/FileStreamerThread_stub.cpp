// FileStreamerThread_stub.cpp — link stub for the R1 TRE-load driver.
//
// FileStreamer.cpp references FileStreamerThread on its threaded read path.
// The driver installs FileStreamer with useThread=false (FileStreamer::install
// in main.cpp), so that path is never taken at runtime — but the symbols must
// still link. These stubs are dead code by construction; they exist only to
// satisfy the linker. (Compiling the real FileStreamerThread.cpp would pull in
// sharedThread RunThread/ThreadHandle + Semaphore, none of which the
// single-threaded driver exercises.)
//
// Request objects are only allocated on the threaded path (never executed),
// so the empty ctor / malloc-backed operator new are sufficient.

#include "sharedFile/FirstSharedFile.h"
#include "sharedFile/FileStreamerThread.h"

#include <cstdlib>

void FileStreamerThread::install()
{
	// no-op: single-threaded driver
}

void FileStreamerThread::submitRequest(Request * /*request*/)
{
	// no-op: single-threaded driver
}

void *FileStreamerThread::Request::operator new(size_t size)
{
	return std::malloc(size);
}

void FileStreamerThread::Request::operator delete(void *pointer)
{
	std::free(pointer);
}

FileStreamerThread::Request::Request()
{
	// no-op: never constructed at runtime (threaded path disabled)
}

FileStreamerThread::Request::~Request()
{
	// no-op
}