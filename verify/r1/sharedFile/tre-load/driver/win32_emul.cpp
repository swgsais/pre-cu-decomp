// win32_emul.cpp — POSIX emulation of the Win32 API subset used by the
// file stack (TreeFile / FileStreamer / OsFile / Gate / Mutex / Os /
// PixCounter / ZlibFile) for the R1 TRE-load Linux driver.
//
// The reconstructed units are compiled with -DPLATFORM_WIN32 exactly as the
// target builds them; only this OS-abstraction layer is emulated, so the
// code under test keeps the target's code paths.
//
// Single-threaded driver: critical sections are real pthread mutexes anyway
// (cheap), the FileStreamer thread is stubbed out (FileStreamer::install
// is called with useThread=false), and CreateThread is provided but unused.

#include "windows.h"
#include "io.h"   // _finddata_t / _findfirst family (driver stub)

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <ctime>
#include <pthread.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>

// ----------------------------------------------------------------------
// Handle table: files and events share the HANDLE (void*) namespace.
// ----------------------------------------------------------------------

enum { HK_FILE = 1, HK_EVENT = 2 };

struct EmulHandle
{
	int kind;
	int fd;                       // HK_FILE
	pthread_mutex_t mu;           // HK_EVENT
	pthread_cond_t cv;            // HK_EVENT
	int signaled;                 // HK_EVENT
};

static EmulHandle *handleAlloc(int kind)
{
	EmulHandle *h = (EmulHandle *)calloc(1, sizeof(EmulHandle));
	h->kind = kind;
	h->fd = -1;
	return h;
}

static EmulHandle *handleOf(HANDLE h)
{
	return (EmulHandle *)h;
}

// ----------------------------------------------------------------------
// Thread-local last-error
// ----------------------------------------------------------------------

static pthread_key_t g_lastErrorKey;
static pthread_once_t g_lastErrorOnce = PTHREAD_ONCE_INIT;

static void lastErrorDestroy(void *p) { free(p); }

static DWORD *lastErrorSlot()
{
	pthread_once(&g_lastErrorOnce, [] {
		pthread_key_create(&g_lastErrorKey, lastErrorDestroy);
	});
	DWORD *slot = (DWORD *)pthread_getspecific(g_lastErrorKey);
	if (!slot)
	{
		slot = (DWORD *)calloc(1, sizeof(DWORD));
		pthread_setspecific(g_lastErrorKey, slot);
	}
	return slot;
}

DWORD WINAPI GetLastError(void)
{
	return *lastErrorSlot();
}

void emul_SetLastError(DWORD e)   // not in the stub; used internally + by units
{
	*lastErrorSlot() = e;
}

// ----------------------------------------------------------------------
// Files
// ----------------------------------------------------------------------

HANDLE WINAPI CreateFileA(LPCSTR name, DWORD access, DWORD /*share*/,
                          const void */*sa*/, DWORD creation, DWORD /*flags*/,
                          HANDLE /*template*/)
{
	if (!name)
	{
		*lastErrorSlot() = 2; // ERROR_FILE_NOT_FOUND
		return INVALID_HANDLE_VALUE;
	}

	int flags = 0;
	if ((access & GENERIC_READ) && (access & GENERIC_WRITE))
		flags = O_RDWR;
	else if (access & GENERIC_WRITE)
		flags = O_WRONLY;
	else
		flags = O_RDONLY;

	switch (creation)
	{
	case CREATE_NEW:    flags |= O_CREAT | O_EXCL; break;
	case CREATE_ALWAYS: flags |= O_CREAT | O_TRUNC; break;
	case OPEN_EXISTING: break;
	case OPEN_ALWAYS:   flags |= O_CREAT; break;
	case TRUNCATE_EXISTING: flags |= O_TRUNC; break;
	default: break;
	}

	int fd = ::open(name, flags, 0644);
	if (fd < 0)
	{
		*lastErrorSlot() = 2 + (errno == ENOENT ? 0 : 1);
		return INVALID_HANDLE_VALUE;
	}

	EmulHandle *h = handleAlloc(HK_FILE);
	h->fd = fd;
	return (HANDLE)h;
}

BOOL WINAPI ReadFile(HANDLE handle, void *buf, DWORD n, DWORD *read, void */*overlapped*/)
{
	EmulHandle *h = handleOf(handle);
	if (!h || h->kind != HK_FILE)
		return FALSE;
	ssize_t r = ::read(h->fd, buf, (size_t)n);
	if (r < 0)
	{
		if (read) *read = 0;
		return FALSE;
	}
	if (read) *read = (DWORD)r;
	return TRUE;
}

BOOL WINAPI WriteFile(HANDLE handle, const void *buf, DWORD n, DWORD *written, void */*overlapped*/)
{
	EmulHandle *h = handleOf(handle);
	if (!h || h->kind != HK_FILE)
		return FALSE;
	ssize_t w = ::write(h->fd, buf, (size_t)n);
	if (w < 0)
	{
		if (written) *written = 0;
		return FALSE;
	}
	if (written) *written = (DWORD)w;
	return TRUE;
}

DWORD WINAPI GetFileSize(HANDLE handle, LPDWORD sizeHigh)
{
	EmulHandle *h = handleOf(handle);
	if (!h || h->kind != HK_FILE)
		return (DWORD)-1;
	struct stat st;
	if (::fstat(h->fd, &st) != 0)
		return (DWORD)-1;
	if (sizeHigh) *sizeHigh = 0;   // files under 4 GiB in this test set
	return (DWORD)st.st_size;
}

DWORD WINAPI SetFilePointer(HANDLE handle, LONG dist, LONG *distHigh, DWORD method)
{
	EmulHandle *h = handleOf(handle);
	if (!h || h->kind != HK_FILE)
		return (DWORD)-1;
	// The engine's file API is 32-bit int-based; the high dword is always 0
	// for this test set (all files < 4 GiB).
	if (distHigh && *distHigh != 0)
		return (DWORD)-1;
	int whence = SEEK_SET;
	if (method == FILE_CURRENT) whence = SEEK_CUR;
	else if (method == FILE_END) whence = SEEK_END;
	off_t r = ::lseek(h->fd, (off_t)dist, whence);
	if (r < 0)
		return (DWORD)-1;
	if (distHigh) *distHigh = 0;
	return (DWORD)r;
}

BOOL WINAPI CloseHandle(HANDLE handle)
{
	EmulHandle *h = handleOf(handle);
	if (!h)
		return FALSE;
	if (h->kind == HK_FILE && h->fd >= 0)
		::close(h->fd);
	else if (h->kind == HK_EVENT)
	{
		pthread_mutex_destroy(&h->mu);
		pthread_cond_destroy(&h->cv);
	}
	free(h);
	return TRUE;
}

DWORD WINAPI GetFileAttributesA(const char *name)
{
	if (!name)
		return INVALID_FILE_ATTRIBUTES;
	struct stat st;
	if (::stat(name, &st) != 0)
		return INVALID_FILE_ATTRIBUTES;
	return S_ISDIR(st.st_mode) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
}

BOOL WINAPI CreateDirectoryA(LPCSTR name, const void */*sa*/)
{
	if (!name)
		return FALSE;
	if (::mkdir(name, 0755) != 0)
		return FALSE;
	return TRUE;
}

// ----------------------------------------------------------------------
// FindFirstFile/FindNextFile — minimal directory enumeration.
// The pattern's directory part is opened; the base name may contain '*'
// (only a trailing '*' or a bare '*' is supported, which is all the file
// stack uses).
// ----------------------------------------------------------------------

struct FindState
{
	DIR *dir;
	char dirPath[1024];
	char basePattern[256];
	bool prefixMatch;   // pattern base is a literal prefix
	char prefix[256];
	struct dirent *ent;
	bool first;
};

static void splitPattern(const char *pattern, char *dir, size_t dirLen, char *base, size_t baseLen)
{
	const char *slash = strrchr(pattern, '/');
	if (slash)
	{
		size_t n = (size_t)(slash - pattern);
		if (n >= dirLen) n = dirLen - 1;
		memcpy(dir, pattern, n);
		dir[n] = 0;
		snprintf(base, baseLen, "%s", slash + 1);
	}
	else
	{
		snprintf(dir, dirLen, ".");
		snprintf(base, baseLen, "%s", pattern);
	}
}

HANDLE WINAPI FindFirstFileA(LPCSTR pattern, WIN32_FIND_DATA *data)
{
	if (!pattern || !data)
		return INVALID_HANDLE_VALUE;

	FindState *fs = (FindState *)calloc(1, sizeof(FindState));
	fs->first = true;
	splitPattern(pattern, fs->dirPath, sizeof(fs->dirPath), fs->basePattern, sizeof(fs->basePattern));

	// Split the base into literal prefix + wildcard part.
	const char *star = strchr(fs->basePattern, '*');
	if (star)
	{
		size_t n = (size_t)(star - fs->basePattern);
		if (n >= sizeof(fs->prefix)) n = sizeof(fs->prefix) - 1;
		memcpy(fs->prefix, fs->basePattern, n);
		fs->prefix[n] = 0;
		fs->prefixMatch = true;
	}
	else
	{
		fs->prefixMatch = false;
	}

	fs->dir = ::opendir(fs->dirPath);
	if (!fs->dir)
	{
		free(fs);
		return INVALID_HANDLE_VALUE;
	}

	EmulHandle *h = handleAlloc(HK_FILE);   // reuse the handle slot; fd unused
	h->fd = -1;
	// Stash FindState in the event fields (unused for HK_FILE here).
	h->signaled = (int)(intptr_t)fs;
	return (HANDLE)h;
}

BOOL WINAPI FindNextFileA(HANDLE handle, WIN32_FIND_DATA *data)
{
	EmulHandle *h = handleOf(handle);
	if (!h)
		return FALSE;
	FindState *fs = (FindState *)(intptr_t)h->signaled;
	if (!fs)
		return FALSE;

	for (;;)
	{
		errno = 0;
		struct dirent *ent = ::readdir(fs->dir);
		if (!ent)
			return FALSE;   // no more files (Win32: FALSE + GetLastError)
		fs->ent = ent;

		const char *name = ent->d_name;
		if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
			continue;
		if (fs->prefixMatch && strncmp(name, fs->prefix, strlen(fs->prefix)) != 0)
			continue;

		memset(data, 0, sizeof(*data));
		snprintf(data->cFileName, sizeof(data->cFileName), "%s", name);
		char full[1200];
		snprintf(full, sizeof(full), "%s/%s", fs->dirPath, name);
		struct stat st;
		if (::stat(full, &st) == 0)
		{
			data->dwFileAttributes = S_ISDIR(st.st_mode) ? FILE_ATTRIBUTE_DIRECTORY : FILE_ATTRIBUTE_NORMAL;
			data->nFileSizeLow = (DWORD)st.st_size;
			data->nFileSizeHigh = 0;
		}
		return TRUE;
	}
}

BOOL WINAPI FindClose(HANDLE handle)
{
	EmulHandle *h = handleOf(handle);
	if (!h)
		return FALSE;
	FindState *fs = (FindState *)(intptr_t)h->signaled;
	if (fs)
	{
		if (fs->dir) ::closedir(fs->dir);
		free(fs);
	}
	free(h);
	return TRUE;
}

// ----------------------------------------------------------------------
// Events (Gate)
// ----------------------------------------------------------------------

HANDLE WINAPI CreateEventA(const void */*sa*/, BOOL /*manualReset*/, BOOL initialState, const char */*name*/)
{
	EmulHandle *h = handleAlloc(HK_EVENT);
	pthread_mutex_init(&h->mu, NULL);
	pthread_cond_init(&h->cv, NULL);
	h->signaled = initialState ? 1 : 0;
	return (HANDLE)h;
}

BOOL WINAPI SetEvent(HANDLE handle)
{
	EmulHandle *h = handleOf(handle);
	if (!h || h->kind != HK_EVENT)
		return FALSE;
	pthread_mutex_lock(&h->mu);
	h->signaled = 1;
	pthread_cond_broadcast(&h->cv);
	pthread_mutex_unlock(&h->mu);
	return TRUE;
}

BOOL WINAPI ResetEvent(HANDLE handle)
{
	EmulHandle *h = handleOf(handle);
	if (!h || h->kind != HK_EVENT)
		return FALSE;
	pthread_mutex_lock(&h->mu);
	h->signaled = 0;
	pthread_mutex_unlock(&h->mu);
	return TRUE;
}

DWORD WINAPI WaitForSingleObject(HANDLE handle, DWORD /*milliseconds*/)
{
	EmulHandle *h = handleOf(handle);
	if (!h || h->kind != HK_EVENT)
		return (DWORD)-1;
	pthread_mutex_lock(&h->mu);
	while (!h->signaled)
		pthread_cond_wait(&h->cv, &h->mu);
	pthread_mutex_unlock(&h->mu);
	return WAIT_OBJECT_0;
}

// ----------------------------------------------------------------------
// Critical sections (Mutex) — pthread mutex in the stub's DebugInfo slot
// ----------------------------------------------------------------------

BOOL emul_InitializeCriticalSection(CRITICAL_SECTION *cs)
{
	pthread_mutex_t *m = (pthread_mutex_t *)malloc(sizeof(pthread_mutex_t));
	pthread_mutex_init(m, NULL);
	cs->DebugInfo = m;
	cs->LockCount = 0;
	cs->RecursionCount = 0;
	cs->OwningThread = 0;
	cs->LockSemaphore = 0;
	cs->SpinCount = 0;
	return TRUE;
}

void emul_DeleteCriticalSection(CRITICAL_SECTION *cs)
{
	if (cs->DebugInfo)
	{
		pthread_mutex_destroy((pthread_mutex_t *)cs->DebugInfo);
		free(cs->DebugInfo);
		cs->DebugInfo = 0;
	}
}

void emul_EnterCriticalSection(CRITICAL_SECTION *cs)
{
	pthread_mutex_lock((pthread_mutex_t *)cs->DebugInfo);
}

void emul_LeaveCriticalSection(CRITICAL_SECTION *cs)
{
	pthread_mutex_unlock((pthread_mutex_t *)cs->DebugInfo);
}

BOOL emul_TryEnterCriticalSection(CRITICAL_SECTION *cs)
{
	return pthread_mutex_trylock((pthread_mutex_t *)cs->DebugInfo) == 0 ? TRUE : FALSE;
}

// ----------------------------------------------------------------------
// Time
// ----------------------------------------------------------------------

BOOL WINAPI QueryPerformanceCounter(LARGE_INTEGER *li)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	li->QuadPart = (LONGLONG)ts.tv_sec * 1000000000LL + ts.tv_nsec;
	return TRUE;
}

BOOL WINAPI QueryPerformanceFrequency(LARGE_INTEGER *li)
{
	li->QuadPart = 1000000000LL;   // nanosecond counter
	return TRUE;
}

VOID WINAPI GetLocalTime(LPSYSTEMTIME st)
{
	time_t t = ::time(NULL);
	struct tm tmv;
	localtime_r(&t, &tmv);
	st->wYear = (WORD)(tmv.tm_year + 1900);
	st->wMonth = (WORD)(tmv.tm_mon + 1);
	st->wDayOfWeek = (WORD)tmv.tm_wday;
	st->wDay = (WORD)tmv.tm_mday;
	st->wHour = (WORD)tmv.tm_hour;
	st->wMinute = (WORD)tmv.tm_min;
	st->wSecond = (WORD)tmv.tm_sec;
	st->wMilliseconds = 0;
}

VOID WINAPI Sleep(DWORD ms)
{
	struct timespec ts;
	ts.tv_sec = ms / 1000;
	ts.tv_nsec = (long)(ms % 1000) * 1000000L;
	while (nanosleep(&ts, &ts) != 0 && errno == EINTR)
		;
}

// ----------------------------------------------------------------------
// TLS (PerThreadData)
// ----------------------------------------------------------------------

#define MAX_TLS 64
static pthread_key_t g_tlsKeys[MAX_TLS];
static bool g_tlsUsed[MAX_TLS];
static pthread_once_t g_tlsOnce = PTHREAD_ONCE_INIT;

static void tlsSlotDestroy(void *p) { free(p); }

static void tlsInit()
{
	for (int i = 0; i < MAX_TLS; ++i)
	{
		g_tlsUsed[i] = false;
		if (pthread_key_create(&g_tlsKeys[i], tlsSlotDestroy) != 0)
			g_tlsKeys[i] = (pthread_key_t)-1;
	}
}

DWORD WINAPI TlsAlloc(void)
{
	pthread_once(&g_tlsOnce, tlsInit);
	for (int i = 0; i < MAX_TLS; ++i)
	{
		if (!g_tlsUsed[i] && g_tlsKeys[i] != (pthread_key_t)-1)
		{
			g_tlsUsed[i] = true;
			return (DWORD)i;
		}
	}
	return (DWORD)-1;
}

BOOL WINAPI TlsFree(DWORD index)
{
	if (index >= MAX_TLS || !g_tlsUsed[index])
		return FALSE;
	g_tlsUsed[index] = false;
	return TRUE;
}

LPVOID WINAPI TlsGetValue(DWORD index)
{
	if (index >= MAX_TLS || !g_tlsUsed[index])
		return 0;
	return pthread_getspecific(g_tlsKeys[index]);
}

BOOL WINAPI TlsSetValue(DWORD index, LPVOID value)
{
	if (index >= MAX_TLS || !g_tlsUsed[index])
		return FALSE;
	return pthread_setspecific(g_tlsKeys[index], value) == 0 ? TRUE : FALSE;
}

// ----------------------------------------------------------------------
// Threads (provided; the driver runs single-threaded)
// ----------------------------------------------------------------------

struct ThreadTrampoline
{
	unsigned int (WINAPI *fn)(void *);
	void *param;
};

static void *threadTrampoline(void *p)
{
	ThreadTrampoline *t = (ThreadTrampoline *)p;
	unsigned int r = t->fn(t->param);
	free(t);
	// pthread requires a non-NULL return; the value is ignored by joiners.
	return (void *)(intptr_t)r;
}

HANDLE WINAPI CreateThread(void */*sa*/, SIZE_T /*stackSize*/,
                           unsigned int (WINAPI *fn)(void *), void *param,
                           DWORD /*creationFlags*/, LPDWORD threadId)
{
	ThreadTrampoline *t = (ThreadTrampoline *)malloc(sizeof(ThreadTrampoline));
	t->fn = fn;
	t->param = param;
	pthread_t pt;
	if (pthread_create(&pt, NULL, threadTrampoline, t) != 0)
	{
		free(t);
		return 0;
	}
	if (threadId) *threadId = (DWORD)(intptr_t)pt;
	return (HANDLE)pt;
}

VOID WINAPI ExitThread(DWORD /*code*/)
{
	pthread_exit(NULL);
}

DWORD WINAPI GetCurrentThreadId(void)
{
	return (DWORD)syscall(SYS_gettid);
}

DWORD WINAPI GetCurrentProcessId(void)
{
	return (DWORD)::getpid();
}

BOOL WINAPI SetPriorityClass(HANDLE /*h*/, int /*priority*/) { return TRUE; }
BOOL WINAPI SetThreadPriority(HANDLE /*h*/, int /*priority*/) { return TRUE; }
DWORD WINAPI SuspendThread(HANDLE /*h*/) { return (DWORD)-1; }
DWORD WINAPI ResumeThread(HANDLE /*h*/) { return (DWORD)-1; }
BOOL WINAPI TerminateThread(HANDLE /*h*/, DWORD /*code*/) { return FALSE; }

// ----------------------------------------------------------------------
// Heap / global memory
// ----------------------------------------------------------------------

HANDLE WINAPI GetProcessHeap(void) { return (HANDLE)1; }

LPVOID WINAPI HeapAlloc(HANDLE /*h*/, DWORD /*flags*/, SIZE_T n)
{
	return malloc(n);
}

BOOL WINAPI HeapFree(HANDLE /*h*/, DWORD /*flags*/, LPVOID p)
{
	free(p);
	return TRUE;
}

HGLOBAL WINAPI GlobalAlloc(UINT /*flags*/, SIZE_T n)
{
	return (HGLOBAL)malloc(n);
}

LPVOID WINAPI GlobalLock(HGLOBAL h)
{
	return (LPVOID)h;   // our "moveable" globals are already direct pointers
}

BOOL WINAPI GlobalUnlock(HGLOBAL /*h*/) { return TRUE; }

HGLOBAL WINAPI GlobalFree(HGLOBAL h)
{
	free(h);
	return 0;
}

// ----------------------------------------------------------------------
// Misc
// ----------------------------------------------------------------------

BOOL WINAPI IsDebuggerPresent(void) { return FALSE; }

// MessageBoxA: Report.cpp's fatal-error dialog. The driver has no UI; report
// nothing and return IDCANCEL (2). Never reached on the TRE-load path.
int  WINAPI MessageBoxA(HWND /*hWnd*/, LPCSTR /*text*/, LPCSTR /*caption*/, UINT /*type*/)
{
	return 2;   // IDCANCEL
}

// ----------------------------------------------------------------------
// Byte order (stub sharedFoundation/ByteOrder.h maps htonl/ntohl to
// swapBytes32; Iff.cpp calls them). x86 is little-endian, network order is
// big-endian -> plain byte swap.
// ----------------------------------------------------------------------
int swapBytes32(int v)
{
	return (int)__builtin_bswap32((unsigned int)v);
}

// ----------------------------------------------------------------------
// DuplicateString (lineage sharedFoundation Misc.h:147). The stub
// FirstSharedFoundation.h only declares it; units that call it without
// including the real Misc.h (Iff/ConfigFile/CrashReportInformation) need an
// out-of-line definition. Body matches the lineage (NON_NULL assert wrapper
// omitted — a no-op in release builds). The real Misc.h's inline version is
// a weak symbol; this strong one satisfies the rest at link time.
// ----------------------------------------------------------------------
char *DuplicateString(const char *s)
{
	if (!s)
		return NULL;
	const size_t length = strlen(s) + 1;
	char *result = new char[length];
	memcpy(result, s, length);
	return result;
}

// ----------------------------------------------------------------------
// Process/thread pseudo-handles (PerThreadData.cpp threadInstall, only on
// the !isNewThread third-party-thread path — never taken by the
// single-threaded driver, but they must link).
// ----------------------------------------------------------------------
HANDLE WINAPI GetCurrentProcess(void) { return (HANDLE)(intptr_t)-1; }
HANDLE WINAPI GetCurrentThread(void)  { return (HANDLE)(intptr_t)-2; }

BOOL WINAPI DuplicateHandle(HANDLE /*srcProcess*/, HANDLE sourceHandle,
                            HANDLE /*destProcess*/, HANDLE *destHandle,
                            DWORD /*access*/, BOOL /*inheritHandle*/, DWORD /*options*/)
{
	if (destHandle)
		*destHandle = sourceHandle;   // shallow copy; pseudo-handles
	return TRUE;
}

// ----------------------------------------------------------------------
// Os.cpp (win32) support APIs. The driver never calls Os::install(), so
// these are link-only; bodies fill output structs with neutral defaults and
// return success/failure neutrals. None of them affect the TRE-load path.
// ----------------------------------------------------------------------

HANDLE WINAPI GetStockObject(int /*index*/) { return (HANDLE)0; }

ATOM   WINAPI RegisterClassExA(const WNDCLASSEX */*wc*/) { return (ATOM)0; }

HWND   WINAPI CreateWindowA(LPCSTR /*cls*/, LPCSTR /*name*/, DWORD /*style*/,
                            int /*x*/, int /*y*/, int /*w*/, int /*h*/,
                            HWND /*parent*/, HMENU /*menu*/, HINSTANCE /*inst*/,
                            LPVOID /*param*/)
{
	return (HWND)0;
}

HCURSOR WINAPI LoadCursorA(HINSTANCE /*inst*/, LPCSTR /*cursor*/) { return (HCURSOR)0; }

VOID   WINAPI GlobalMemoryStatus(MEMORYSTATUS *m)
{
	if (!m) return;
	memset(m, 0, sizeof(*m));
	m->dwLength = sizeof(*m);
	m->dwMemoryLoad = 0;
	m->dwTotalPhys = (SIZE_T)2 << 30;   // 2 GiB placeholder
	m->dwAvailPhys = (SIZE_T)1 << 30;
}

BOOL   WINAPI GetVersionExA(OSVERSIONINFOA *v)
{
	if (!v) return FALSE;
	// Pre-CU target era: Windows XP (5.1), NT platform.
	v->dwMajorVersion = 5;
	v->dwMinorVersion = 1;
	v->dwBuildNumber = 2600;
	v->dwPlatformId = 2;   // VER_PLATFORM_WIN32_NT
	v->szCSDVersion[0] = 0;
	return TRUE;
}

VOID   WINAPI GetSystemInfo(SYSTEM_INFO *s)
{
	if (!s) return;
	memset(s, 0, sizeof(*s));
	s->dwPageSize = 4096;
	s->dwNumberOfProcessors = 1;
	s->dwAllocationGranularity = 65536;
}

LONG   WINAPI RegOpenKeyExA(HKEY /*root*/, LPCSTR /*sub*/, DWORD /*opt*/,
                            DWORD /*access*/, HKEY *result)
{
	if (result) *result = (HKEY)0;
	return 1;   // failure: no registry in the emulation
}

LONG   WINAPI RegQueryValueExA(HKEY /*key*/, LPCSTR /*name*/, DWORD /*res*/,
                               DWORD *type, void *data, DWORD *size)
{
	if (type) *type = 0;
	if (size) *size = 0;
	return 1;   // failure
}

LONG   WINAPI RegCloseKey(HKEY /*key*/) { return 0; }

BOOL   WINAPI GetKeyboardLayoutNameA(LPSTR name)
{
	if (name) name[0] = 0;
	return FALSE;
}

BOOL   WINAPI RegisterHotKey(HWND /*h*/, int /*id*/, UINT /*mod*/, UINT /*vk*/) { return TRUE; }
BOOL   WINAPI UnregisterHotKey(HWND /*h*/, int /*id*/) { return TRUE; }

// Message pump: the driver has no messages, so these report "no message".
BOOL   WINAPI GetMessageA(MSG *m, HWND /*h*/, UINT /*min*/, UINT /*max*/)
{
	if (m) memset(m, 0, sizeof(*m));
	return FALSE;   // 0 == no message (would block on a real pump)
}

BOOL   WINAPI PeekMessageA(MSG *m, HWND /*h*/, UINT /*min*/, UINT /*max*/, UINT /*remove*/)
{
	if (m) memset(m, 0, sizeof(*m));
	return FALSE;
}

BOOL   WINAPI TranslateMessage(const MSG */*m*/) { return FALSE; }

LRESULT WINAPI DispatchMessageA(const MSG */*m*/) { return (LRESULT)0; }

DWORD  WINAPI FormatMessageA(DWORD /*flags*/, const void */*src*/, DWORD /*id*/,
                             DWORD /*lang*/, LPSTR buf, DWORD size, void */*args*/)
{
	if (buf && size) buf[0] = 0;
	return 0;
}

VOID WINAPI RaiseException(DWORD code, DWORD /*flags*/, DWORD /*n*/, const void */*data*/)
{
	// 0x406D1388 is MSVC's thread-naming exception (Os::setThreadName): the
	// win32 code wraps it in __try/__except(EXCEPTION_CONTINUE_EXECUTION),
	// i.e. the debugger swallows it. No debugger here -> ignore it too.
	if (code == 0x406D1388)
		return;
	fprintf(stderr, "RaiseException: code=0x%08lx (emulated: aborting)\n", (unsigned long)code);
	fflush(stderr);
	::abort();
}

BOOL WINAPI OutputDebugStringA(LPCSTR s)
{
	if (s)
		fputs(s, stderr);
	return TRUE;
}

int WINAPI MultiByteToWideChar(UINT /*codePage*/, DWORD /*flags*/, LPCSTR src,
                               int srcLen, LPWSTR dst, int dstLen)
{
	// Latin-1 -> UTF-16LE: one byte per source char. Good enough for the
	// ASCII/latin-1 file names and log strings in this test set.
	int n = srcLen > 0 ? srcLen : (int)strlen(src);
	if (dstLen < n)
		n = dstLen;
	for (int i = 0; i < n; ++i)
		dst[i] = (WCHAR)(unsigned char)src[i];
	return n;
}

DWORD WINAPI GetModuleFileNameA(HMODULE /*h*/, LPSTR buf, DWORD size)
{
	ssize_t n = ::readlink("/proc/self/exe", buf, (size_t)size - 1);
	if (n <= 0)
	{
		buf[0] = 0;
		return 0;
	}
	buf[n] = 0;
	return (DWORD)n;
}

DWORD WINAPI GetCurrentDirectoryA(DWORD size, LPSTR buf)
{
	if (::getcwd(buf, (size_t)size) != 0)
		return 0;
	return 0;
}

// MSVC secure-fopen used by the TreeFile_SearchNode debug probe.
int fopen_s(FILE **fp, const char *name, const char *mode)
{
	*fp = ::fopen(name, mode);
	return *fp ? 0 : errno;
}

// ----------------------------------------------------------------------
// MSVC <io.h> dir walk (TreeFile_SearchNode SearchPath manifest walk).
// Only reachable via SearchPath nodes; the driver uses SearchTree only,
// but the symbols must link. Implemented on opendir/readdir.
// ----------------------------------------------------------------------

struct FindDataState
{
	DIR *dir;
	char dirPath[1024];
};

intptr_t _findfirst(const char *pattern, struct _finddata_t *data)
{
	if (!pattern || !data)
		return (intptr_t)-1;

	// pattern is "<dir>/*" (the only form the manifest walk builds).
	char dir[1024];
	snprintf(dir, sizeof(dir), "%s", pattern);
	char *star = strrchr(dir, '/');
	if (!star)
		return (intptr_t)-1;
	*star = 0;

	FindDataState *fs = (FindDataState *)calloc(1, sizeof(FindDataState));
	snprintf(fs->dirPath, sizeof(fs->dirPath), "%s", dir);
	fs->dir = ::opendir(fs->dirPath);
	if (!fs->dir)
	{
		free(fs);
		return (intptr_t)-1;
	}
	return (intptr_t)fs;
}

int _findnext(intptr_t handle, struct _finddata_t *data)
{
	FindDataState *fs = (FindDataState *)handle;
	if (!fs || !fs->dir || !data)
		return -1;
	for (;;)
	{
		struct dirent *ent = ::readdir(fs->dir);
		if (!ent)
			return -1;
		if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
			continue;
		memset(data, 0, sizeof(*data));
		snprintf(data->name, sizeof(data->name), "%s", ent->d_name);
		char full[1200];
		snprintf(full, sizeof(full), "%s/%s", fs->dirPath, ent->d_name);
		struct stat st;
		if (::stat(full, &st) == 0)
		{
			data->attrib = S_ISDIR(st.st_mode) ? _A_SUBDIR : _A_NORMAL;
			data->size = (long long)st.st_size;
			data->time_write = st.st_mtime;
		}
		return 0;
	}
}

int _findclose(intptr_t handle)
{
	FindDataState *fs = (FindDataState *)handle;
	if (!fs)
		return -1;
	if (fs->dir)
		::closedir(fs->dir);
	free(fs);
	return 0;
}

// ----------------------------------------------------------------------
// Interlocked*
// ----------------------------------------------------------------------

LONG WINAPI InterlockedIncrement(volatile LONG *p)
{
	return (LONG)__sync_add_and_fetch(p, 1);
}

LONG WINAPI InterlockedDecrement(volatile LONG *p)
{
	return (LONG)__sync_sub_and_fetch(p, 1);
}

LONG WINAPI InterlockedExchange(volatile LONG *p, LONG v)
{
	return (LONG)__sync_lock_test_and_set(p, v);
}

LONG64 WINAPI InterlockedCompareExchange64(volatile LONG64 *p, LONG64 ex, LONG64 cmp)
{
	return (LONG64)__sync_val_compare_and_swap(p, cmp, ex);
}

LONG64 WINAPI InterlockedExchange64(volatile LONG64 *p, LONG64 v)
{
	return (LONG64)__sync_lock_test_and_set(p, v);
}