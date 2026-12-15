// Os_stub.cpp — minimal Os implementation for the R1 TRE-load driver.
//
// The file stack (TreeFile / TreeFile_SearchNode / Iff) references exactly
// four Os:: functions:
//   - Os::isMainThread()      (TreeFile.cpp:796 — only on the open-FAILURE
//                              path, `if (!file && Os::isMainThread())`)
//   - Os::getAbsolutePath()   (SearchPath ctor + stripTreeFileSearchPathFromFile
//                              — the driver uses SearchTree, never SearchPath,
//                              and never calls the strip utility)
//   - Os::writeFile()         (Iff.cpp:435 — the Iff WRITE path; the driver
//                              only reads)
//   - Os::getLastError()      (error reporting)
//
// None of these are on the SearchTree read/enumerate path the R1 test
// exercises, so they are link-only here. The real reconstructed Os.cpp
// (sharedFoundation/src/win32/Os.cpp) is NOT compiled into the driver: it
// drags in FloatingPointUnit / ConfigSharedFoundation / Clock / a message
// pump / registry / hotkey Win32 surface, none of which the TRE-load path
// touches. This stub provides the four referenced functions with reasonable
// bodies (so even if one were reached, it behaves correctly).
//
// Os.h itself is the REAL header (the cc-stubs Os.h forwards to the public
// Os.h -> src/win32/Os.h), so the signatures below match the target exactly.

#include "sharedFile/FirstSharedFile.h"
#include "sharedFoundation/Os.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <limits.h>

bool Os::isMainThread()
{
	// Single-threaded driver: we are always on the main thread.
	return true;
}

bool Os::writeFile(const char *fileName, const void *data, int length)
{
	if (!fileName || !data)
		return false;
	FILE *fp = fopen(fileName, "wb");
	if (!fp)
		return false;
	const size_t written = fwrite(data, 1, (size_t)length, fp);
	fclose(fp);
	return written == (size_t)length;
}

char *Os::getLastError()
{
	// The emulated layer has no Win32 message table; report the POSIX errno
	// text instead. Static buffer (matches the real API's caller-owned char*).
	static char buffer[256];
	snprintf(buffer, sizeof(buffer), "errno %d: %s", errno, strerror(errno));
	return buffer;
}

bool Os::getAbsolutePath(const char *relativePath, char *absolutePath, int absolutePathBufferSize)
{
	if (!relativePath || !absolutePath || absolutePathBufferSize <= 0)
		return false;

	// Already absolute?
	if (relativePath[0] == '/')
	{
		snprintf(absolutePath, (size_t)absolutePathBufferSize, "%s", relativePath);
		return true;
	}

	// Relative: prepend the current working directory.
	char cwd[PATH_MAX];
	if (!getcwd(cwd, sizeof(cwd)))
		return false;

	// Avoid a double slash when cwd is "/"
	if (cwd[1] == 0)   // cwd == "/"
		snprintf(absolutePath, (size_t)absolutePathBufferSize, "/%s", relativePath);
	else
		snprintf(absolutePath, (size_t)absolutePathBufferSize, "%s/%s", cwd, relativePath);
	return true;
}