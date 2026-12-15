// Driver-local windows.h for the R1 TRE-load Linux driver.
//
// Pulls in the cc-stubs windows.h (the same declaration surface the -m32
// syntax checks use) and adds the few declarations/constants the file stack
// needs that the stub lacks, plus real (pthread-backed) critical-section
// overrides of the stub's inline no-ops.
//
// This header shadows cc-stubs' windows.h via -I ordering: put the driver
// directory FIRST on the include path.
#ifndef DRIVER_WINDOWS_H
#define DRIVER_WINDOWS_H

// GCC has no __int64 keyword. When _MSC_VER is defined (not the case for the
// driver build — see build.sh) the stub windows.h skips its own
// `typedef long long __int64` fallback; provide the names as macros then.
#if defined(_MSC_VER)
#ifndef __int64
#define __int64 long long
#endif
#ifndef __uint64
#define __uint64 unsigned long long
#endif
#endif

// The stub FirstSharedFoundation.h emits `typedef long intptr_t` guarded by
// _STUB_INTPTR_ADDED; with real glibc headers that conflicts with stdint.h's
// `typedef int intptr_t`. Claim the guard and pull in the real stdint.h so
// intptr_t/uintptr_t are always available.
#ifndef _STUB_INTPTR_ADDED
#define _STUB_INTPTR_ADDED
#endif
#include <stdint.h>

// MSVC case-insensitive string compares -> POSIX equivalents.
#include <string.h>
#include <strings.h>
#ifndef _stricmp
#define _stricmp strcasecmp
#endif
#ifndef _strnicmp
#define _strnicmp strncasecmp
#endif

#include "<rig>/cc-stubs/deps/sharedFoundation/windows.h"

// ----------------------------------------------------------------------
// Constants the file stack uses that the stub lacks.
// ----------------------------------------------------------------------
#ifndef FILE_SHARE_WRITE
#define FILE_SHARE_WRITE 2
#endif
#ifndef FILE_ATTRIBUTE_DIRECTORY
#define FILE_ATTRIBUTE_DIRECTORY 0x10
#endif
#ifndef INVALID_FILE_ATTRIBUTES
#define INVALID_FILE_ATTRIBUTES ((DWORD)-1)
#endif
#ifndef FILE_FLAG_RANDOM_ACCESS
#define FILE_FLAG_RANDOM_ACCESS 0x10000000
#endif
#ifndef FILE_BEGIN
#define FILE_BEGIN 0
#endif
#ifndef FILE_CURRENT
#define FILE_CURRENT 1
#endif
#ifndef FILE_END
#define FILE_END 2
#endif
#ifndef CREATE_NEW
#define CREATE_NEW 1
#endif
#ifndef CREATE_ALWAYS
#define CREATE_ALWAYS 2
#endif
#ifndef OPEN_ALWAYS
#define OPEN_ALWAYS 4
#endif
#ifndef TRUNCATE_EXISTING
#define TRUNCATE_EXISTING 5
#endif
#ifndef GENERIC_WRITE
#define GENERIC_WRITE 0x40000000
#endif
#ifndef FILE_MAP_WRITE
#define FILE_MAP_WRITE 0x0002
#endif

// ----------------------------------------------------------------------
// Extra API declarations (implemented in win32_emul.cpp).
// ----------------------------------------------------------------------
HANDLE  WINAPI CreateEventA(const void *, BOOL, BOOL, const char *);
#ifndef CreateEvent
#define CreateEvent CreateEventA
#endif
BOOL    WINAPI SetEvent(HANDLE);
BOOL    WINAPI ResetEvent(HANDLE);
DWORD   WINAPI SetFilePointer(HANDLE, LONG, LONG *, DWORD);
DWORD   WINAPI GetFileAttributesA(const char *);
#ifndef GetFileAttributes
#define GetFileAttributes GetFileAttributesA
#endif
int     fopen_s(FILE **fp, const char *name, const char *mode);

// ----------------------------------------------------------------------
// Real critical sections. The stub declares these as inline no-ops (fine
// for syntax checks); the driver replaces them with pthread mutexes stored
// in the stub's CRITICAL_SECTION::DebugInfo slot. The #defines below shadow
// the stub's inline functions at every call site compiled after this header.
// ----------------------------------------------------------------------
BOOL    emul_InitializeCriticalSection(CRITICAL_SECTION *cs);
void    emul_DeleteCriticalSection(CRITICAL_SECTION *cs);
void    emul_EnterCriticalSection(CRITICAL_SECTION *cs);
void    emul_LeaveCriticalSection(CRITICAL_SECTION *cs);
BOOL    emul_TryEnterCriticalSection(CRITICAL_SECTION *cs);

#undef  InitializeCriticalSection
#define InitializeCriticalSection(cs) emul_InitializeCriticalSection(cs)
#undef  DeleteCriticalSection
#define DeleteCriticalSection(cs) emul_DeleteCriticalSection(cs)
#undef  EnterCriticalSection
#define EnterCriticalSection(cs) emul_EnterCriticalSection(cs)
#undef  LeaveCriticalSection
#define LeaveCriticalSection(cs) emul_LeaveCriticalSection(cs)
#ifndef TryEnterCriticalSection
#undef  TryEnterCriticalSection
#define TryEnterCriticalSection(cs) emul_TryEnterCriticalSection(cs)
#endif

#endif // DRIVER_WINDOWS_H