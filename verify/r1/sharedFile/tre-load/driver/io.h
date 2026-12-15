// io.h stub for the R1 driver: MSVC's <io.h> dir-walk surface used by
// TreeFile_SearchNode.cpp's SearchPath manifest walk (_findfirst/_findnext/
// _findclose). Implemented on POSIX opendir/readdir in win32_emul.cpp.
// Mirrors cc-stubs/stubs/io.h but with intptr_t handles (what the SearchNode
// code expects).
#ifndef DRIVER_IO_H
#define DRIVER_IO_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

struct _finddata_t {
	unsigned attrib;
	time_t   time_write;
	long long size;   // MSVC __int64; plain long long so io.h stands alone
	char     name[260];
};

intptr_t _findfirst(const char *pattern, struct _finddata_t *data);
int      _findnext(intptr_t handle, struct _finddata_t *data);
int      _findclose(intptr_t handle);

#define _A_NORMAL 0x00
#define _A_RDONLY 0x01
#define _A_HIDDEN 0x02
#define _A_SYSTEM 0x04
#define _A_SUBDIR 0x10

#endif