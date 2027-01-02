// ======================================================================
//
// original_runtime.cpp
//
// C runtime functions of the hook DLL that go to the original's C runtime (Visual C++ 6.0) instead of our compiler's.
// Each name below is defined here, so the linker takes it before the library's own (/FORCE:MULTIPLE).
//
// Why, by group:
//  - Conversion of floats to integers: VC6 keeps the low 32 bits of a 64-bit result. The newer function gives 0x80000000.
//  - pow, acos, asin, fmod: the client runs the floating point unit with 24-bit precision much of the time. The newer library then
//    uses SSE2 code, which ignores that setting. The results differ in the last digit for 4 % (pow), 8 % (acos) and 20 % (asin) of
//    ordinary values. hook_main.cpp turns the SSE2 versions of sin, cos, tan and log10 off as well.
//  - Classification of characters, and numbers to and from text: bytes from 0x80 on, digits, exponents, "1.#INF".
//  - Time: VC6 uses its own rule for daylight saving time and its own table of the time zone.
//  - File numbers and streams: fopen, close and write already run in the original's runtime, which has its own tables.
//
// The functions that only share a state (malloc, fopen, rand ...) are in data/recomp/crt_bind.tsv.
//
// ======================================================================

#define ORIGINAL_RUNTIME(name, address) \
	extern "C" __declspec(naked) void __cdecl name() { __asm { __asm mov eax, address __asm jmp eax } }

// floats to integers; the argument is on the floating point stack
ORIGINAL_RUNTIME(_ftol2_sse,     0x0131E27C)
ORIGINAL_RUNTIME(_ftol2,         0x0131E27C)
ORIGINAL_RUNTIME(_ftoul2_legacy, 0x0131E27C)

// arguments on the floating point stack
ORIGINAL_RUNTIME(_CIpow,  0x0131E2B0)
ORIGINAL_RUNTIME(_CIacos, 0x0131F530)
ORIGINAL_RUNTIME(_CIasin, 0x01321D40)
ORIGINAL_RUNTIME(_CIfmod, 0x0131F4FA)

ORIGINAL_RUNTIME(isalpha,  0x0131DF39)
ORIGINAL_RUNTIME(isupper,  0x0131DF67)
ORIGINAL_RUNTIME(islower,  0x0131DF8F)
ORIGINAL_RUNTIME(isdigit,  0x0131DFB7)
ORIGINAL_RUNTIME(isxdigit, 0x0131DFDF)
ORIGINAL_RUNTIME(isspace,  0x0131E00C)
ORIGINAL_RUNTIME(ispunct,  0x0131E034)
ORIGINAL_RUNTIME(isalnum,  0x0131E05C)
ORIGINAL_RUNTIME(isprint,  0x0131E08A)
ORIGINAL_RUNTIME(tolower,  0x0131D6E8)
ORIGINAL_RUNTIME(toupper,  0x01320212)
ORIGINAL_RUNTIME(iswdigit, 0x01321AFC)
ORIGINAL_RUNTIME(iswprint, 0x01321B48)
ORIGINAL_RUNTIME(towupper, 0x0132044B)

ORIGINAL_RUNTIME(_itoa,  0x01335F2F)
ORIGINAL_RUNTIME(atoi,   0x0131ED1A)
ORIGINAL_RUNTIME(atol,   0x0131EC8F)
ORIGINAL_RUNTIME(atof,   0x0131EE18)
ORIGINAL_RUNTIME(strtol, 0x0132130F)
ORIGINAL_RUNTIME(strtod, 0x01412010)
ORIGINAL_RUNTIME(_gcvt,  0x01321275)

ORIGINAL_RUNTIME(_time32,      0x0131D575)
ORIGINAL_RUNTIME(_localtime32, 0x01320CBD)
ORIGINAL_RUNTIME(_gmtime32,    0x0132082B)
ORIGINAL_RUNTIME(_mktime32,    0x01320935)
ORIGINAL_RUNTIME(_ctime32,     0x0132034D)
ORIGINAL_RUNTIME(asctime,      0x01321183)
ORIGINAL_RUNTIME(_ftime32,     0x01320366)

ORIGINAL_RUNTIME(_fileno,     0x0140673A)
ORIGINAL_RUNTIME(_filelength, 0x014066B0)
ORIGINAL_RUNTIME(_stat32,     0x0131F9D3)

// _timezone of the original's runtime; localtime sets it
extern "C" int __cdecl _get_timezone(long *seconds)
{
	*seconds = *reinterpret_cast<long const *>(0x018F12DC);
	return 0;
}

// the header of our runtime turns _open into this call; _open of the original is 0x0133471D
extern "C" int __cdecl _sopen_dispatch(char const *path, int flags, int, int mode, int *file, int)
{
	*file = reinterpret_cast<int (__cdecl *)(char const *, int, int)>(0x0133471D)(path, flags, mode);
	return *file < 0 ? -1 : 0;
}

// every printf to memory; _vsnprintf of the original is 0x01320536. "All the room there is" comes as the largest count.
extern "C" int __cdecl __stdio_common_vsprintf(unsigned __int64 options, char *buffer, unsigned count, char const *format, void *, char *arguments)
{
	const unsigned room = count > 0x7FFFFFFF ? 0x7FFFFFFF : count;
	const int length = reinterpret_cast<int (__cdecl *)(char *, unsigned, char const *, char *)>(0x01320536)(buffer, room, format, arguments);
	if ((options & 2) != 0 && count != 0 && (length < 0 || static_cast<unsigned>(length) >= count))   // snprintf of C99 always ends the text
		buffer[count - 1] = 0;
	return length;
}

// ======================================================================
