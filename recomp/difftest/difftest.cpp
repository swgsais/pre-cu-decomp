// Runs a function of the original and its rebuilt copy on the same made-up memory and compares
// what they did. No game is started: the original image is mapped as data at its own base, the
// hook DLL is mapped without running its start code, and neither has working imports, so a
// function that needs the system faults and counts as "not decided".
//
// usage: difftest <original.exe> <swgrecomp.dll> <list.txt> <out.tsv>
//   list.txt: <original va hex> <rva of the copy hex> per line, and after a ';' the calls to replace by a
//   stand-in and the globals to fill (written by tools/python/difftest_calls.py)
//
// Every dword of the arena is a pointer into the arena, a small number or zero, so members and
// chains can be followed. `this` and the arguments point to different blocks. Compared: argument
// bytes removed, memory written in the arena, and eax (reported apart: a void function leaves junk).
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vector>
typedef unsigned int u32;
static const u32 ARENA = 0x10000, HEAP = 0x10000, ALL = ARENA + HEAP, BLOCK = 0x1000;
static u32 *arena, *fresh, *after;
static u32 dllLo, dllHi;
static volatile u32 savedEsp, savedEbp, savedEbx, savedEsi, savedEdi, resEax, resEdx, resEsp, startEsp;
static volatile double resSt; static volatile u32 fpu; static unsigned char fenv_[28];
static volatile u32 target, args[8], thisp;
static volatile LONG faulted; static volatile u32 faultAt;
static HANDLE go, done;

static __declspec(naked) void recover() {
    __asm { mov esp, savedEsp
            mov ebp, savedEbp
            mov ebx, savedEbx
            mov esi, savedEsi
            mov edi, savedEdi
            cld
            ret }
}
// Ends that count as an answer in the wild stage: 1 a throw, 2 more calls than fit, 3 a request for too much memory.
// Both sides have to end the same way; what they did up to that point is compared.
static bool soft; static volatile u32 ended, endedOn;
static void __cdecl stop_here(u32 kind, u32 on) {
    if (!soft) { *(volatile int *)4 = 0; return; }
    ended = kind; endedOn = on; resEsp = startEsp; resEax = resEdx = 0; fpu = 0;
    __asm { mov esp, savedEsp
            jmp recover }
}
static void __stdcall thrown(void *, void *) { stop_here(1, 0); }
// The game keeps the FPU in single precision (FloatingPointUnit::install, 0x00AA7B00): every x87 result is rounded to 24 bits.
// DT_FPU=37F is the state after fninit, with 64 bits.
static volatile unsigned short fpuMode = 0x007F;
static __declspec(naked) void invoke() {
    __asm { fninit
            fldcw fpuMode
            mov savedEsp, esp
            mov savedEbp, ebp
            mov savedEbx, ebx
            mov savedEsi, esi
            mov savedEdi, edi
            push 0
            push 0
            push 0
            push 0
            push args[28]
            push args[24]
            push args[20]
            push args[16]
            push args[12]
            push args[8]
            push args[4]
            push args[0]
            mov startEsp, esp
            mov ecx, thisp
            mov edx, 0
            mov eax, 0x5A5A5A5A
            mov ebx, 0x11111111
            mov esi, 0x22222222
            mov edi, 0x33333333
            call target
            mov resEsp, esp
            mov resEax, eax
            mov resEdx, edx
            fnstenv fenv_
            mov fpu, 0
            cmp word ptr fenv_[8], 0xFFFF
            je nothing
            mov fpu, 1
            fstp resSt
        nothing:
            jmp recover }
}
static DWORD faultCode; static u32 faultData;
// The code of both sides can only be written while the stand-ins are put in: a tested function may write anywhere, and
// a changed instruction would stay for every later function.
static u32 codeLo[2] = {0x401000, 0}, codeHi[2] = {0x15DC000, 0};
static void code_writable(bool on, u32 lo = 0, u32 hi = 0) {
    DWORD o; const DWORD p = on ? PAGE_EXECUTE_READWRITE : PAGE_EXECUTE_READ;
    if (hi) VirtualProtect((void *)lo, hi - lo, p, &o);
    else for (int i = 0; i < 2; ++i) if (codeHi[i]) VirtualProtect((void *)codeLo[i], codeHi[i] - codeLo[i], p, &o);
}
#include "patch.h"
#include "calls.h"
static bool was_freed(u32 a);
#include "wild.h"
#include "cover.h"
// Every run starts from the data the start-up code left: a static made by an earlier function lies in test memory that is
// used again, so its guard would say ready while its content is gone. The pages are read-only until the first write.
struct Zone { u32 lo, hi; char *saved, *dirty; };
static Zone zones[4]; static int zoneN; static u32 written[0x4000], writtenN;
static void watch(u32 lo, u32 hi) {
    if (zoneN == 4 || hi <= lo) return;
    lo &= ~0xFFFu; hi = (hi + 0xFFF) & ~0xFFFu;
    Zone z = {lo, hi, (char *)VirtualAlloc(0, hi - lo, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE), (char *)calloc((hi - lo) >> 12, 1)};
    if (!z.saved || !z.dirty) ExitProcess(8);
    memcpy(z.saved, (void *)lo, hi - lo); DWORD o; VirtualProtect(z.saved, hi - lo, PAGE_READONLY, &o);      // a tested function may write anywhere
    if (!VirtualProtect((void *)lo, hi - lo, PAGE_READONLY, &o)) ExitProcess(8);
    zones[zoneN++] = z;
}
static void watch_data(u32 base, const char *name = ".data\0") {
    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew); IMAGE_SECTION_HEADER *x = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) if (!memcmp(x[i].Name, name, 6)) watch(base + x[i].VirtualAddress, base + x[i].VirtualAddress + x[i].Misc.VirtualSize);
}
static bool first_write(EXCEPTION_POINTERS *p) {
    if (p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || p->ExceptionRecord->ExceptionInformation[0] != 1) return false;
    const u32 a = (u32)p->ExceptionRecord->ExceptionInformation[1];
    for (int i = 0; i < zoneN; ++i) if (a >= zones[i].lo && a < zones[i].hi) {
        char &d = zones[i].dirty[(a - zones[i].lo) >> 12]; if (d || writtenN == 0x4000) return false;
        DWORD o; if (!VirtualProtect((void *)(a & ~0xFFFu), 0x1000, PAGE_READWRITE, &o)) return false;
        d = 1; written[writtenN++] = a & ~0xFFFu; return true;
    }
    return false;
}
static void first_state() {
    for (u32 k = 0; k < writtenN; ++k) for (int i = 0; i < zoneN; ++i) if (written[k] >= zones[i].lo && written[k] < zones[i].hi) {
        const u32 off = written[k] - zones[i].lo; memcpy((void *)written[k], zones[i].saved + off, 0x1000); zones[i].dirty[off >> 12] = 0;
        DWORD o; VirtualProtect((void *)written[k], 0x1000, PAGE_READONLY, &o); break;
    }
    writtenN = 0;
}
static LONG CALLBACK veh(EXCEPTION_POINTERS *p) {
    if (cover_hit(p) || first_write(p)) return EXCEPTION_CONTINUE_EXECUTION;
    u32 ip = p->ContextRecord->Eip;
    if (!faulted && virtual_call(p)) return EXCEPTION_CONTINUE_EXECUTION;
    if (faulted) return EXCEPTION_CONTINUE_SEARCH;
    if (wild_access(p)) return EXCEPTION_CONTINUE_EXECUTION;
    faulted = 1; faultAt = ip; faultCode = p->ExceptionRecord->ExceptionCode;
    faultData = p->ExceptionRecord->NumberParameters > 1 ? (u32)p->ExceptionRecord->ExceptionInformation[1] : 0;
    // a call to nowhere: name the place it came from
    if (faultData == ip && on_stack(p->ContextRecord->Esp)) { u32 b = *(u32 *)p->ContextRecord->Esp; if (in_original(b) || in_copy(b)) faultAt = b; }
    p->ContextRecord->Eip = (u32)&recover;
    p->ContextRecord->Esp = savedEsp;
    p->ContextRecord->EFlags &= ~0x500;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD WINAPI worker(void *) {
    ULONG room = 0x10000; SetThreadStackGuarantee(&room);          // endless recursion must still leave room to report it
    void *old; __asm { mov eax, fs:[0]
                       mov old, eax }
    SetEvent(done);
    for (;;) {
        WaitForSingleObject(go, INFINITE);
        invoke();
        __asm { mov eax, old
                mov fs:[0], eax
                fninit }
        SetEvent(done);
    }
}
// x87 and SSE round differently: two numbers a few units in the last place apart are the same. DT_ULPS=0 takes only equal ones.
// Only values that can be numbers count: a zero against a small integer, or 3 against 4, is a difference.
static u32 nearUlps = 0x400;
static bool strict;                                                // DT_STRICT=1: a byte that only the original writes is a difference too
static u32 permLo, permHi;
static bool number_(u32 a) { a &= 0x7FFFFFFF; return !a || a >= 0x21800000 && a < 0x7F800000; }   // zero, or 2^-60 and more
static bool near_(u32 a, u32 b) {
    if ((a & 0x7FFFFFFF) == 0x7FC00000 && (b & 0x7FFFFFFF) == 0x7FC00000) return true;   // no number, either sign
    if (a >= permLo && a < permHi && b >= permLo && b < permHi) return true;
    u32 x = a & 0x7FFFFFFF, y = b & 0x7FFFFFFF, d = x > y ? x - y : y - x;
    if (!x && !y) return true;
    if (!nearUlps || !number_(a) || !number_(b)) return false;
    if (x < 0x35000000 && y < 0x35000000) return true;             // both next to zero: what is left of a difference of equal numbers
    if ((a ^ b) >> 31 || x - (u32)arena < ALL || y - (u32)arena < ALL) return false;
    return d <= nearUlps;
}
// Two harmless differences. The original's compiler copies the one byte of an empty object (a comparator)
// from whatever is on its stack, ours does not; and ours has parts of the node pool inlined, so its nodes
// come from memory of the start-up code instead of the place both sides share.
static bool empty_(u32 a, u32 b, u32 was) {
    if (strict) return false;
    if (b == was && !((a ^ b) & 0xFF000000) && ((a ^ b) < 0x100 || (a & 0xFF) == ((a >> 8) & 0xFF))) return true;
    return (b >= permLo && b < permHi) || (a >= permLo && a < permHi);
}
// a null pointer that was moved to a page of its own on one side only
// or two blocks from the heap: our node pool uses a freed block again, the original's replaced one does not
static bool heap_(u32 a) { return a - (u32)arena >= ARENA && a - (u32)arena < ALL; }
static bool moved(u32 a, u32 b) { return wild_ && (heap_(a) && heap_(b) || a - LOW < 0x10000 && a - LOW == (b & ~3u) || b - LOW < 0x10000 && b - LOW == (a & ~3u)); }
// one or two bytes written next to old ones: no number
static bool part_(u32 a, u32 b, u32 was) { return !((a ^ was) >> 8) && !((b ^ was) >> 8) || !((a ^ was) >> 16) && !((b ^ was) >> 16); }
static bool other_word(u32 a, u32 b, u32 was) { return a != b && !moved(a, b) && (part_(a, b, was) || !near_(a, b)) && !empty_(a, b, was) && !(in_original(a) && in_copy(b)) && !(on_stack(a) && on_stack(b)); }
struct Res { int state; u32 eax, pop, at, fpu, top, back, ended, on; float st; };           // state 0 ok, 1 fault, 2 time out
static HANDLE th; static DWORD patience = 2000;
// both sides allocate from the same place in the same order, so equal code gets equal addresses
static u32 top, back, perm, permEnd; static bool starting;        // start-up code gets memory that stays
static const u32 CUTS = HEAP / 8; static u32 cut[2][CUTS], cutSize[2][CUTS], cutN[2];       // start and size of each block, per side
static void *__cdecl take(u32 n) {
    if (starting) { u32 p = perm; perm += (n + 7) & ~7u; if (n > 0x1000000 || perm > permEnd) *(volatile int *)4 = 0; return (void *)p; }
    if (n > HEAP / 2 || top + n + 8 > ALL) { stop_here(3, n > HEAP / 2 ? n : 0); return 0; }
    u32 p = top; top += (n + 7) & ~7u; if (n && cutN[side_] < CUTS) { cut[side_][cutN[side_]] = p; cutSize[side_][cutN[side_]++] = n; }
    return (char *)arena + p;
}
static u32 gone[256], goneN;           // blocks given back by either side: their first word may hold the link of a free list
static int __cdecl drop(void *p) { if (goneN < 256) gone[goneN++] = (u32)p; return 0; }
static bool was_freed(u32 a) { for (u32 i = 0; i < goneN; ++i) if (a + 4 > gone[i] && a < gone[i] + 4) return true; return false; }
static int __cdecl drop_node(void *p, u32 n) { drop(p); if (n <= 128 && (u32)p - (u32)arena < ARENA) back += (n + 7) & ~7u; return 0; }     // the library's own small blocks come with their size
// where our compiler put the release inline, the block hangs in the free list of its size: list i holds blocks of 8 * (i + 1) bytes
static u32 listed(u32 *pool) {
    u32 sum = 0;
    for (u32 i = 0; pool && i < 16; ++i)
        for (u32 p = pool[i], k = 0; p - (u32)arena < ARENA; p = *(u32 *)p) { sum += 8 * (i + 1); if (++k > 400) return 0x1000000; }     // a loop: the same block given back twice, no answer
    return sum;
}
static void redirect(u32 at, void *to) {
    DWORD o; VirtualProtect((void *)at, 5, PAGE_EXECUTE_READWRITE, &o);
    *(unsigned char *)at = 0xE9; *(u32 *)(at + 1) = (u32)to - at - 5;
}
static void *__cdecl cast(void *object, int, void *, void *, int) { return object; }      // dynamic_cast without class information
static u32 atoi_hex(const char *s) { return s ? strtoul(s, 0, 16) : 0; }
static void redirect_all(const char *list, u32 base, void *to) {
    for (; list && *list; ) { redirect(base + strtoul(list, (char **)&list, 16), to); if (*list == ',') ++list; }
}
// What the C runtime of either side needs from the system: data for the thread, locks, the time. The test has one
// thread and the time stands still, so both sides see the same.
static u32 ptd_[2][0x200];
static void *__cdecl org_ptd() { return ptd_[0]; }
static void *__cdecl cpy_ptd() { return ptd_[1]; }
static int __cdecl nothing_() { return 0; }
static void *__cdecl take_clear(u32 n, u32 size) { void *p = take(n * size); if (p && n * size < HEAP) memset(p, 0, n * size); return p; }
static u32 __cdecl time_(u32 *p) { if (p) *p = 0x40000000; return 0x40000000; }
static unsigned __int64 __cdecl time64_(unsigned __int64 *p) { if (p) *p = 0x40000000; return 0x40000000; }
static int __stdcall sys1(void *) { return 1; }
static int __stdcall sys2(void *, u32) { return 1; }
static int __stdcall sys3(void *, u32, u32) { return 1; }
static int __stdcall clock_(u32 *p) { p[0] = 0x12345678; p[1] = 0; return 1; }
static int __stdcall rate_(u32 *p) { p[0] = 1000000; p[1] = 0; return 1; }
static u32 __stdcall ticks_() { return 0x123456; }
static const struct { const char *name; void *to; } system_[] = {
    {"EnterCriticalSection", sys1}, {"LeaveCriticalSection", sys1}, {"InitializeCriticalSection", sys1}, {"DeleteCriticalSection", sys1},
    {"TryEnterCriticalSection", sys1}, {"InitializeCriticalSectionAndSpinCount", sys2}, {"InitializeCriticalSectionEx", sys3},
    {"QueryPerformanceCounter", clock_}, {"QueryPerformanceFrequency", rate_}, {"GetSystemTimeAsFileTime", clock_},
    {"GetTickCount", ticks_}, {"OutputDebugStringA", sys1}, {0, 0}};
// imports that only touch the caller's own memory or locks get their real address, the rest stay unresolved
static void imports(u32 base) {
    static const char *const ok[] = {"EnterCriticalSection", "LeaveCriticalSection", "InitializeCriticalSection",
        "InitializeCriticalSectionAndSpinCount", "InitializeCriticalSectionEx", "DeleteCriticalSection", "TryEnterCriticalSection",
        "InterlockedIncrement", "InterlockedDecrement", "InterlockedExchange", "InterlockedExchangeAdd", "InterlockedCompareExchange",
        "EncodePointer", "DecodePointer", "GetCurrentThreadId", "TlsGetValue", "FlsGetValue", "GetLastError", "SetLastError",
        "IsProcessorFeaturePresent", "Sleep", "lstrlenA", "lstrlenW", "MultiByteToWideChar", "WideCharToMultiByte", 0};
    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
    IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)(base + nt->OptionalHeader.DataDirectory[1].VirtualAddress);
    HMODULE k = GetModuleHandleA("kernel32.dll");
    for (; d->Name; ++d) {
        const bool system = !_stricmp((char *)base + d->Name, "kernel32.dll");
        u32 *n = (u32 *)(base + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk)), *a = (u32 *)(base + d->FirstThunk);
        for (; *n; ++n, ++a) {
            // a slot nobody filled holds the offset of a name, which can be a mapped address: make the call fault
            u32 f = 0xFFFF0000; DWORD o;
            for (int i = 0; system && ok[i]; ++i)
                if (!(*n >> 31) && !strcmp((char *)base + *n + 2, ok[i])) { u32 g = (u32)GetProcAddress(k, ok[i]); if (g) f = g; break; }
            for (int i = 0; system && system_[i].name; ++i) if (!(*n >> 31) && !strcmp((char *)base + *n + 2, system_[i].name)) f = (u32)system_[i].to;
            VirtualProtect(a, 4, PAGE_EXECUTE_READWRITE, &o); *a = f;
        }
    }
}
// One side often takes a block more (the temporary of a returned string), so equal blocks lie at different places.
// follow() starts at the pointers both sides left behind and compares block with block. Bytes that nobody wrote are left out.
static u32 pairA[CUTS], pairC[CUTS], pairN;
static int block_of(int side, u32 p) { p -= (u32)arena; for (u32 i = 0; i < cutN[side]; ++i) if (cut[side][i] == p) return (int)i; return -1; }
static bool ends_block(int side, u32 first, u32 p) { int i = block_of(side, first); return i >= 0 && p - first && p - first <= cutSize[side][i]; }
// q and r are the words before: a pointer to the end of a block is also the start of the next one
static void pair_up(const u32 *a, const u32 *c, u32 i) {
    for (u32 k = 1; k < 3 && k <= i; ++k) if (ends_block(0, a[i - k], a[i]) || ends_block(1, c[i - k], c[i])) return;
    int x = block_of(0, a[i]), y = block_of(1, c[i]); if (x < 0 || y < 0) return;
    for (u32 k = 0; k < pairN; ++k) if (pairA[k] == (u32)x) return;
    if (pairN < CUTS) { pairA[pairN] = x; pairC[pairN++] = y; }
}
// DT_BLOCKS=file: the blocks of both sides, for reading a difference
static void show_blocks(const u32 *was, const u32 *now) {
    FILE *f = getenv("DT_BLOCKS") ? fopen(getenv("DT_BLOCKS"), "a") : 0; if (!f) return;
    for (int side = 0; side < 2; ++side) for (u32 i = 0; i < cutN[side] && i < 12; ++i) {
        fprintf(f, "%s %08X %u:", side ? "copy" : "orig", (u32)arena + cut[side][i], cutSize[side][i]);
        for (u32 k = 0; k < cutSize[side][i] && k < 96; k += 4) fprintf(f, " %08X", (side ? now : was)[(cut[side][i] + k) / 4]);
        fprintf(f, "\n");
    }
    fclose(f);
}
static bool follow(const Res &a, const Res &c, const u32 *after, int seed, char *text) {
    pairN = 0; const u32 *now = (const u32 *)arena;
    for (u32 i = 0; i < ARENA / 4; ++i) if (heap_(after[i]) && heap_(now[i]) && !was_freed((u32)arena + i * 4)) pair_up(after, now, i);
    if (heap_(a.eax) && heap_(c.eax)) pair_up(&a.eax, &c.eax, 0);
    for (u32 k = 0; k < pairN; ++k) {
        const u32 x = cut[0][pairA[k]], y = cut[1][pairC[k]], n = cutSize[0][pairA[k]], m = cutSize[1][pairC[k]];
        if (was_freed((u32)arena + x) || was_freed((u32)arena + y)) continue;
        const u32 *u = after + x / 4, *v = now + y / 4;
        for (u32 i = 0; i < (n < m ? n : m); i += 4) {
            u32 g = u[i / 4], h = v[i / 4]; if (heap_(g) && heap_(h)) { pair_up(u, v, i / 4); continue; }
            if (g == h || near_(g, h) || (in_original(g) && in_copy(h)) || (on_stack(g) && on_stack(h))) continue;
            for (u32 b = 0; b < 4 && i + b < n && i + b < m; ++b) {
                const u32 e = g >> b * 8 & 255, f = h >> b * 8 & 255;
                if (e != f && e != 0xCD && f != 0xCD) { sprintf(text, "seed %d content of block %u (%u and %u bytes) at %X: %08X and %08X", seed, k, n, m, i, g, h); show_blocks(after, now); return false; }
            }
        }
        if (((n + 7) ^ (m + 7)) & ~7u) { sprintf(text, "seed %d content of block %u: %u and %u bytes", seed, k, n, m); return false; }
    }
    return true;
}
// a thread stopped while it holds a lock of the system leaves the others waiting for ever, ExitProcess too: end the process from outside
static volatile LONG beat;
static DWORD WINAPI watchdog(void *) {
    for (LONG seen = -1;;) { Sleep(20000); if (beat == seen) TerminateProcess(GetCurrentProcess(), 3); seen = beat; }
}
static Res run(u32 f, int seed) {
    ++beat;
    memcpy(arena, fresh, ARENA); memset((char *)arena + ARENA, 0xCD, HEAP); top = ARENA; back = 0; cutN[side_] = 0;
    target = f; faulted = 0; ended = endedOn = 0; logN[side_] = 0; pageN[side_] = 0; seed_ = seed;
    if (!th) { faulted = 1; th = CreateThread(0, 1 << 20, worker, 0, 0, 0); if (WaitForSingleObject(done, 10000)) TerminateProcess(GetCurrentProcess(), 3); faulted = 0; }
    SetEvent(go);
    Res r = {0};
    if (WaitForSingleObject(done, patience) != WAIT_OBJECT_0) {
        CONTEXT c; c.ContextFlags = CONTEXT_FULL; SuspendThread(th); GetThreadContext(th, &c);
        r.at = c.Eip;                                  // where it was still busy: the first address of ours on the stack if outside
        for (u32 *q = (u32 *)c.Esp, n = 0; n < 60 && !(r.at >= 0x401000 && r.at < 0x1B00000) && !(r.at >= dllLo && r.at < dllHi); ++n) r.at = q[n];
        TerminateThread(th, 0); WaitForSingleObject(th, 1000); CloseHandle(th); th = 0; ResetEvent(done);
        r.state = 2; return r;
    }
    if (faulted) {
        // an overflow uses up the guard page, the next one in the same thread would end the process: new thread
        if (faultCode == EXCEPTION_STACK_OVERFLOW) { TerminateThread(th, 0); WaitForSingleObject(th, 1000); CloseHandle(th); th = 0; ResetEvent(done); }
        r.state = 1; r.at = faultAt; return r;
    }
    r.eax = resEax; r.pop = resEsp - startEsp; r.fpu = fpu; r.st = fpu ? (float)resSt : 0; r.top = top; r.back = back; r.ended = ended; r.on = endedOn;
    return r;
}
// shared with the parent: which start-up routine is running, for the message when the process dies in it
static u32 *at_;
// a small valid container of the original's library: `this` is a tree with three nodes (strings, lists of numbers
// and plain numbers can all read the values), the arguments are a key, a node or a place for the result
static void tree(int seed) {
    memset(fresh, 0, ARENA);
    u32 base = (u32)arena, h = base + 0xB000; u32 *f = fresh;
    #define AT(a) f[((a) - base) / 4]
    for (u32 n = 0; n < 4; ++n) {
        u32 p = h + n * 0x100, text = base + 0xC000 + n * 0x20;
        AT(text) = 0x00003161 + (n << 8);                                   // "a1" .. "a4"
        for (u32 o = 16; o < 0x80; o += 12) { AT(p + o) = text; AT(p + o + 4) = text + 2; AT(p + o + 8) = text + 0x10; }
        AT(p) = n ? 1 : 0; AT(p + 4) = n == 1 ? h : h + 0x100;
        AT(p + 8) = n < 2 ? h + 0x200 : 0; AT(p + 12) = n < 2 ? h + 0x300 : 0;
    }
    for (u32 o = 0; o < 0x40; o += 12) { AT(base + o) = h; AT(base + o + 4) = 3; }
    u32 text = base + 0xD000, key = base + 0x3000; AT(text) = 0x00003161 + (seed & 1 ? 0x300 : 0x700);
    for (u32 o = 0; o < 0x60; o += 12) { AT(key + o) = text; AT(key + o + 4) = text + 2; AT(key + o + 8) = text + 0x10; }
    AT(base + 0x4000) = h + 0x100; AT(base + 0x5000) = h;
    thisp = base; for (int i = 0; i < 8; ++i) args[i] = 0;
    if (seed == 12 || seed == 13) { args[0] = key; args[1] = base + 0x4000; }
    if (seed == 14) { args[0] = h + 0x200; args[1] = h; args[2] = key; }
    if (seed == 15) { args[0] = base + 0x1000; args[1] = key; args[2] = key; }
    if (seed == 16) { args[0] = base + 0x1000; args[1] = h + 0x200; args[2] = h + 0x200; args[3] = key; }
    if (seed == 17) { args[0] = base + 0x1000; args[1] = base + 0x4000; args[2] = base + 0x5000; }
    #undef AT
}
// a valid vector and the arguments its members take: position, count, value, range. The length is a multiple of
// most element sizes (1680 and 576 bytes); each element reads as strings "a1" or as addresses.
static void vector_(int seed) {
    memset(fresh, 0, ARENA);
    u32 base = (u32)arena, *f = fresh, begin = base + 0x6000, size = seed == 30 ? 92 : seed == 31 ? 124 : seed & 1 ? 576 : 1680, end = begin + size, pos = begin + size / 2;
    u32 value = base + 0x3000, other = base + 0x4000, place = base + 0x9000, tag = base + 0x5000;
    #define AT(a) f[((a) - base) / 4]
    for (u32 n = 0; n < 16; ++n) AT(base + 0xC000 + n * 0x20) = 0x00003161 + (n << 8);
    for (u32 o = 0; o + 12 <= 1680; o += 12) {
        u32 t = base + 0xC000 + o / 12 % 15 * 0x20;
        AT(begin + o) = t; AT(begin + o + 4) = t + 2; AT(begin + o + 8) = t + 0x10;
        if (o < 0x240) { AT(other + o) = t; AT(other + o + 4) = t + 2; AT(other + o + 8) = t + 0x10; }
        if (o < 0x120) { AT(value + o) = base + 0xC1E0; AT(value + o + 4) = base + 0xC1E2; AT(value + o + 8) = base + 0xC1F0; }
    }
    AT(base + 0xC1E0) = 0x00007A62;
    AT(base) = begin; AT(base + 4) = end; AT(base + 8) = seed == 20 || seed == 26 || seed == 29 ? end + size : end;
    thisp = base; for (int i = 0; i < 8; ++i) args[i] = tag;
    switch (seed) {
    case 18: args[0] = pos; args[1] = value; args[3] = 2; args[4] = 0; break;               // _M_insert_overflow, insert
    case 19: args[0] = end; args[1] = value; args[3] = 1; args[4] = 1; break;
    case 20: case 21: args[0] = pos; args[1] = 2; args[2] = value; break;                   // _M_fill_insert
    case 22: args[0] = value; break;                                                        // push_back into a full one
    case 23: args[0] = 300; args[1] = value; break;                                         // resize, reserve
    case 24: args[0] = begin; args[1] = end; args[2] = place; break;                        // copies of a range
    case 25: args[0] = place; args[1] = 3; args[2] = value; break;                          // fill_n
    case 26: args[0] = pos; args[1] = end; break;                                           // erase
    case 32: args[0] = value; args[1] = 1; break;      // give one element back
    case 30: case 31: args[0] = value; break;   // short and no multiple of most sizes: the size given back shows the element size
    case 27: args[0] = 0; args[1] = value; break;
    case 28: thisp = place; args[0] = value; args[1] = begin; break;                        // constructors
    case 29: args[0] = pos; args[1] = other; args[2] = other + 0x240; break;                // insert a range
    }
    #undef AT
}
static bool close_(double a, double b) {              // results on the FPU stack
    if (a != a && b != b) return true;
    double d = a > b ? a - b : b - a, m = (a < 0 ? -a : a) + (b < 0 ? -b : b);
    return a == b || d <= m * 1e-5;
}
// With stand-ins: memory in which every container is empty, so that loops end. Four words in a row lead to the
// same small block, whose words all lead to the block itself: begin = end, a list or tree with only its head.
static void calm(int phase) {
    for (u32 i = 0; i < ARENA / 4; ++i) {
        u32 block = i >= 0x8000 / 4 ? i / 16 : 0x200 + ((i + phase) / 4 * 37 + phase) % 0x1F0;
        fresh[i] = phase && i >= 0x8000 / 4 && i % 16 == 1 ? 0 : (u32)arena + block * 64;      // the root of an empty tree is zero
    }
    thisp = (u32)arena;
    for (int i = 0; i < 8; ++i) args[i] = (u32)arena + (i + 1) * 0xC00;
}
// Memory in which every way ends: all words of a block lead to the next block, and every eighth block holds
// zeros. Two of the arguments lie on the same way, so a walk from one to the other arrives.
static void chain(int seed) {
    for (u32 i = 0; i < ARENA / 4; ++i) fresh[i] = i / 16 % 8 == 7 ? 0 : (u32)arena + (i / 16 + 1) * 64;
    thisp = (u32)arena + 24 * 64;
    for (int i = 0; i < 8; ++i) args[i] = (u32)arena + (i + 5) * 512;
    const int k = seed - 40;                           // which pair: 0 and 1, 1 and 2, the object and 0
    (k == 2 ? thisp : args[k]) = (u32)arena + 2 * 64; args[k == 2 ? 0 : k + 1] = (u32)arena + 5 * 64;
}
// DT_SHAPES=1: shapes for members that the general ones do not get through.
// 60..67 a tree with three nodes in key order and a key that is in it or not (the key reads as a 64-bit number or as
// a PersistentCrcString); 70..79 a vector of six 28-byte elements, two strings and a number each, and a small count;
// 80, 81 a source object with texts; 82..96 ranges that are valid for every element size
static void shaped(int seed) {
    memset(fresh, 0, ARENA);
    u32 base = (u32)arena, *f = fresh;
    #define AT(a) f[((a) - base) / 4]
    // both sides use the original's class table of PersistentCrcString. A copy: the CRC table lies right behind it
    // in the image, and a function that takes the address for its data would change it for all later ones
    const u32 TABLE = base + 0xE000; for (u32 i = 0; i < 4; ++i) AT(TABLE + i * 4) = ((const u32 *)0x015EA5B8)[i];
    thisp = base; for (int i = 0; i < 8; ++i) args[i] = 0;
    for (u32 n = 0; n < 16; ++n) AT(base + 0xC000 + n * 0x20) = 0x00003161 + (n << 8);
    if (seed < 70) {
        u32 h = base + 0xB000, key = base + 0x3000, k = (seed - 60) % 4, text = seed >= 64; k = k == 3 ? 9 : k + 1;
        u32 n1 = h + 0x100, n2 = h + 0x200, n3 = h + 0x300;
        AT(base) = h; AT(base + 4) = 3;
        AT(h + 4) = n2; AT(h + 8) = n1; AT(h + 12) = n3;
        AT(n2) = 1; AT(n2 + 4) = h; AT(n2 + 8) = n1; AT(n2 + 12) = n3;
        AT(n1 + 4) = n2; AT(n3 + 4) = n2;
        for (u32 n = 1; n < 4; ++n) { u32 v = h + n * 0x100 + 16; AT(v) = text ? TABLE : n * 16; AT(v + 4) = n; AT(v + 8) = text ? base + 0xC000 + n * 0x20 : 0; }
        AT(key) = text ? TABLE : k * 16; AT(key + 4) = k; AT(key + 8) = text ? base + 0xC000 + k * 0x20 : 0;
        args[0] = key;
    } else if (seed >= 82) {
        // every word points four characters further into a text, so any three words in a row are a string of four
        // characters with room for three more, wherever an element starts. The letters are addresses as well, in rising
        // order, so a comparison of what the elements point at gets through. The length is a multiple of the usual sizes
        static const u32 lengths[3] = {1008, 960, 1056};        // 12 16 24 28 36 48 56 112, 20 32 40 60 64 80, 44 88 132
        const u32 n = lengths[(seed - 82) % 3], from = base + 0x6000, to = base + 0x8000, kind = (seed - 82) / 3;
        for (u32 i = 0; i < 0x1000; i += 4) { AT(from + i) = base + 0xC000 + i; AT(to + i) = base + 0xD800 + i; AT(base + 0xC000 + i) = AT(base + 0xD800 + i) = AT(base + 0xF000 + i) = base + 0xF000 + i; }
        if (kind == 0) { args[0] = from; args[1] = from + n; args[2] = to; args[3] = base + 0x3000; }      // first, last, result, tag
        else if (kind == 3) {                                   // first, last, a value that is in the middle, tag
            for (u32 i = 0; i < n; i += 4) AT(base + 0x3000 + i) = f[(from + n / 2 + i - base) / 4];
            args[0] = from; args[1] = from + n; args[2] = base + 0x3000; args[3] = base + 0x3800;
        }
        else {                                                  // a vector that is full, or one with room
            AT(base) = from; AT(base + 4) = kind == 1 ? from + n : from + 2 * n; AT(base + 8) = kind == 1 ? from + n : from + 3 * n;
            args[0] = kind == 1 ? from + n : from; args[1] = kind == 1 ? to : from + n;                    // position, value or first, last
            args[2] = base + 0x3000; args[3] = args[4] = 1;                                               // tag, count, at the end
            if (kind == 4) { args[0] = 5; args[1] = to; }                                                 // a new length, value
        }
    } else if (seed >= 80) {                           // 80, 81: copy of a wide text, a text, three numbers and a text
        u32 from = base + 0x3000, w = base + 0xC400, n = seed == 80 ? 2 : 40;
        for (u32 i = 0; i < n; ++i) { ((unsigned short *)&AT(w))[i] = (unsigned short)('a' + i); ((char *)&AT(w + 0x100))[i] = (char)('A' + i); ((char *)&AT(w + 0x200))[i] = (char)('0' + i % 10); }
        AT(from) = w; AT(from + 4) = w + n * 2; AT(from + 8) = w + n * 2 + 2;
        AT(from + 12) = w + 0x100; AT(from + 16) = w + 0x100 + n; AT(from + 20) = w + 0x101 + n;
        AT(from + 24) = 5; AT(from + 28) = 6; AT(from + 32) = 7;
        AT(from + 36) = w + 0x200; AT(from + 40) = w + 0x200 + n; AT(from + 44) = w + 0x201 + n;
        args[0] = from;
    } else {
        static const u32 counts[5] = {0, 2, 6, 8, 11};
        u32 begin = base + 0x6000, end = begin + 6 * 28;
        for (u32 n = 0; n < 6; ++n) for (u32 i = 0; i < 2; ++i) {
            u32 t = base + 0xC000 + (n * 2 + i) * 0x20, e = begin + n * 28 + i * 12;
            AT(e) = t; AT(e + 4) = t + 2; AT(e + 8) = t + 0x10; AT(begin + n * 28 + 24) = n + 1;
        }
        AT(base) = begin; AT(base + 4) = end; AT(base + 8) = seed >= 75 ? end + 6 * 28 : end;
        args[0] = counts[(seed - 70) % 5];
    }
    #undef AT
}
// DT_NUMBERS: 32 fillings with numbers a game would use. Random memory is mostly addresses and the same few values, so
// "x - n" and "x + n" can look alike: n was 0 in nearly every run.
static void numbers(int seed) {
    const int k = seed - 100, form = k % 8; const bool simple = k < 16; u32 x = 977u + 104729u * seed;
    auto next = [&]() { x = x * 1664525u + 1013904223u; return x >> 8; };
    auto real = [&]() { float v; if (simple) v = (float)(int)(next() % 4096 + 1) / 16.0f; else { u32 m = 0x3C000000u + (next() % 20) * 0x800000u + (next() & 0x7FFFFF); memcpy(&v, &m, 4); }
                        if (next() % 10 < 3) v = -v; u32 m; memcpy(&m, &v, 4); return m; };
    auto whole = [&]() { return next() % 8 ? next() % 24 : 0u - next() % 24; };
    auto place = [&]() { return (u32)arena + (next() & (ARENA - 0x200) & ~3u); };
    for (u32 i = 0; i < ARENA / 4; ++i) {
        const u32 w = next() % 12;
        fresh[i] = form == 0 || form == 1 || form == 3 || form == 4 ? real() : form == 2 ? (w < 6 ? real() : w < 9 ? whole() : place()) : form == 7 ? (w < 4 ? real() : w < 8 ? whole() : place()) : whole();
    }
    thisp = (u32)arena;
    for (int i = 0; i < 8; ++i) {
        const u32 w = form == 7 ? next() % 3 : 0;
        args[i] = form == 1 || form == 3 && i || w == 1 ? real() : form == 4 || form == 5 || w == 2 ? whole() : (u32)arena + (i + 1) * BLOCK;
    }
}
static void fill(int seed) {
    if (seed >= 100) { numbers(seed); return; }
    if (seed >= 60) { shaped(seed); return; }
    if (seed >= 40) { chain(seed); return; }
    if ((siteN || slotN) && (seed == 1 || seed == 2 || seed == 4 || seed == 5)) { calm(seed == 5 ? 3 : seed == 4 ? 0 : seed); if (seed == 5) { args[1] = 3; args[2] = 2; } if (seed == 4) args[0] = 1; return; }
    if (seed >= 18) { vector_(seed); return; }
    if (seed >= 12) { tree(seed); return; }
    u32 x = 12345u + 7919u * seed;
    for (u32 i = 0; i < ARENA / 4; ++i) {
        x = x * 1664525u + 1013904223u; u32 k = (x >> 24) % 10, o = (x >> 8) & 0xFFFF;
        if (seed >= 8) {                               // mostly numbers a game would use
            fresh[i] = k < 2 ? (u32)arena + (o & (ARENA - 0x200) & ~3u) : k < 3 ? (o & 7) : 0x3F000000u + (o << 9) + (k & 1 ? 0x80000000u : 0);
            continue;
        }
        if (seed % 3 == 0) k = k < 9 ? 0 : 7;
        fresh[i] = k < 6 ? (u32)arena + (o & (ARENA - 0x200) & ~3u) : k < 8 ? (o & 31) : k == 8 ? 0 : 0x3F800000u + (o << 6);
    }
    // blocks 0..8 start with begin <= end <= limit, like a vector, a short distance apart
    if (seed % 2 && seed < 8) for (u32 b = 0; b < 9; ++b) {
        u32 *q = fresh + b * BLOCK / 4, a = (u32)arena + 0xA000 + b * 0x400;
        q[0] = a; q[1] = a + 0x90; q[2] = a + 0xF0;
    }
    thisp = (u32)arena;
    for (int i = 0; i < 8; ++i) args[i] = (u32)arena + (i + 1) * BLOCK;
    if (siteN || slotN) for (u32 b = 0; b < 9; ++b) if (!inside(fresh[b * BLOCK / 4])) fresh[b * BLOCK / 4] = (u32)arena + 0x8000 + b * 0x400;
    if (seed == 10) args[0] = args[1] = args[2] = 0x3F200000;
    if (seed >= 8) return;
    if (seed % 4 == 1) { args[1] = 3; args[2] = 2; }
    if (seed % 4 == 3) { args[0] = (u32)arena + 0xA000; args[1] = args[0] + 0x60; args[2] = (u32)arena + 0xE000; }
    if (seed % 4 == 2) { args[0] = 5; }
}
int main(int argc, char **argv) {
    if (argc == 5) {                                   // parent: a child whose low addresses are still free
        char cmd[2000]; sprintf(cmd, "\"%s\" \"%s\" \"%s\" \"%s\" \"%s\" child", argv[0], argv[1], argv[2], argv[3], argv[4]);
        STARTUPINFOA si = {sizeof si}; PROCESS_INFORMATION pi;
        if (!CreateProcessA(argv[0], cmd, 0, 0, TRUE, CREATE_SUSPENDED | CREATE_NO_WINDOW, 0, 0, &si, &pi)) return 9;
        void *p = VirtualAllocEx(pi.hProcess, (void *)0x400000, 0x1700000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        if (!p) { printf("cannot reserve the image base\n"); TerminateProcess(pi.hProcess, 1); return 8; }
        ResumeThread(pi.hThread); WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD c; GetExitCodeProcess(pi.hProcess, &c); return c;
    }
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    FILE *f = fopen(argv[1], "rb"); fseek(f, 0, SEEK_END); long n = ftell(f); rewind(f);
    std::vector<char> b(n); fread(&b[0], 1, n, f); fclose(f);
    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(&b[0] + ((IMAGE_DOS_HEADER *)&b[0])->e_lfanew);
    IMAGE_SECTION_HEADER *s = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i)
        if (s[i].VirtualAddress + s[i].Misc.VirtualSize <= 0x1700000)
            memcpy((char *)0x400000 + s[i].VirtualAddress, &b[0] + s[i].PointerToRawData, min(s[i].SizeOfRawData, s[i].Misc.VirtualSize));
    memcpy((void *)0x400000, &b[0], nt->OptionalHeader.SizeOfHeaders); imports(0x400000);
    HMODULE h = LoadLibraryExA(argv[2], 0, DONT_RESOLVE_DLL_REFERENCES);
    if (!h) { printf("dll %lu\n", GetLastError()); return 7; }
    imports((u32)h); dllLo = (u32)h; dllHi = dllLo + ((IMAGE_NT_HEADERS32 *)(dllLo + ((IMAGE_DOS_HEADER *)dllLo)->e_lfanew))->OptionalHeader.SizeOfImage;
    arena = (u32 *)VirtualAlloc((void *)0x50000000, ALL + 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!arena) arena = (u32 *)VirtualAlloc(0, ALL + 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    { char mn[600]; sprintf(mn, "%s.at", argv[4]); HANDLE m = CreateFileA(mn, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, 0, CREATE_ALWAYS, 0, 0);
      at_ = (u32 *)MapViewOfFile(CreateFileMappingA(m, 0, PAGE_READWRITE, 0, 8, 0), FILE_MAP_WRITE, 0, 0, 8); }
    fresh = (u32 *)malloc(ARENA); after = (u32 *)malloc(ALL);
    AddVectoredExceptionHandler(1, veh); CreateThread(0, 0x10000, watchdog, 0, STACK_SIZE_PARAM_IS_A_RESERVATION, 0);
    go = CreateEventA(0, 0, 0, 0); done = CreateEventA(0, 0, 0, 0);
    redirect_all(getenv("DT_ORGNEW"), 0, take); redirect_all(getenv("DT_ORGDEL"), 0, drop);
    if (getenv("DT_CPYPTD")) {
        redirect_all("1330DE4", 0, take_clear); redirect_all(getenv("DT_CPYCALLOC"), (u32)h, take_clear);
        redirect_all("131D575", 0, time_); redirect_all(getenv("DT_CPYTIME"), (u32)h, time_); redirect_all(getenv("DT_CPYTIME64"), (u32)h, time64_);
        redirect_all("13234B3,1323514", 0, nothing_); redirect_all(getenv("DT_CPYLOCK"), (u32)h, nothing_);
        ((void (__cdecl *)(void *))0x013240DE)(ptd_[0]); redirect_all("13240F1", 0, org_ptd);
        const char *q = getenv("DT_CPYPTD"); u32 v[6]; for (int i = 0; i < 6; ++i) { v[i] = (u32)h + strtoul(q, (char **)&q, 16); if (*q == ',') ++q; }
        *(u32 *)v[2] = v[3]; *(u32 *)v[4] = v[5];         // the current locale and code page are the first ones
        redirect(v[0], cpy_ptd); ((void (__cdecl *)(void *, void *))v[1])(ptd_[1], (void *)v[2]);
    }
    // The copy's runtime keeps an encoded pointer to the application's maths error routine. Without its start-up code the encoded value is 0,
    // which decodes to an address of nowhere. The encoded form of "none" is the cookie itself.
    if (getenv("DT_CPYMATH")) { const char *q = getenv("DT_CPYMATH"); u32 v[2]; for (int i = 0; i < 2; ++i) { v[i] = (u32)h + strtoul(q, (char **)&q, 16); if (*q == ',') ++q; } *(u32 *)v[0] = *(u32 *)v[1]; }
    redirect_all(getenv("DT_CPYNEW"), (u32)h, take); redirect_all(getenv("DT_CPYDEL"), (u32)h, drop);
    redirect_all(getenv("DT_ORGCAST"), 0, cast); redirect_all(getenv("DT_CPYCAST"), (u32)h, cast);
    redirect_all(getenv("DT_ORGNODE"), 0, drop_node); redirect_all(getenv("DT_CPYNODE"), (u32)h, drop_node);
    // constants with a start-up routine: run both tables, what needs the heap or the system just faults
    { u32 *t = (u32 *)atoi_hex(getenv("DT_ORG")); int k = getenv("DT_ORGN") ? atoi(getenv("DT_ORGN")) : 0; int bad = 0;
      fill(1); starting = true; perm = permLo = (u32)VirtualAlloc(0, 0x8000000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); permEnd = permHi = permLo + 0x8000000;
      DWORD t0 = GetTickCount();
      for (int i = 0; i < k; ++i) if (t[i]) { at_[0] = 0; at_[1] = t[i]; bad += run(t[i], 0).state != 0; }
      u32 *q = (u32 *)((u32)h + atoi_hex(getenv("DT_CPY"))); int m = getenv("DT_CPYN") ? atoi(getenv("DT_CPYN")) : 0, bad2 = 0; char wn[600]; sprintf(wn, "%s.why", argv[4]); FILE *why = fopen(wn, "w");
      for (int i = 0; i < m; ++i) if (q[i]) { at_[0] = 1; at_[1] = q[i] - (u32)h; Res z = run(q[i], 0); bad2 += z.state != 0; if (z.state && getenv("DT_WHY")) fprintf(why, "%X %d %X %X %X\n", q[i] - (u32)h, z.state, z.at ? z.at - (u32)h : 0, z.at, (u32)h); }
      char nm[600]; sprintf(nm, "%s.log", argv[4]); FILE *g = fopen(nm, "w"); fprintf(g, "start-up %d of %d, %d of %d, %lu ms, %u bytes\n", k - bad, k, m - bad2, m, GetTickCount() - t0, perm - permLo); starting = false; fclose(g); fclose(why); }
    // DT_GLOBALS=name: the data of both sides as the start-up routines left it, for a comparison of the initial values
    if (getenv("DT_GLOBALS")) {
        char gn[600]; sprintf(gn, "%s.org", getenv("DT_GLOBALS")); FILE *g = fopen(gn, "wb"); fwrite((void *)0x15DC000, 1, 0x19BD000 - 0x15DC000, g); fclose(g);
        sprintf(gn, "%s.cpy", getenv("DT_GLOBALS")); g = fopen(gn, "wb"); fwrite((void *)(dllLo + 0x1000), 1, dllHi - dllLo - 0x1000, g); fclose(g);
        // .mem: every other readable block, as (address, size, bytes): the texts and nodes the variables point to
        sprintf(gn, "%s.mem", getenv("DT_GLOBALS")); g = fopen(gn, "wb"); MEMORY_BASIC_INFORMATION mb; u32 total = 0;
        for (u32 at = 0x10000; at < 0x7FFF0000 && VirtualQuery((void *)at, &mb, sizeof mb); at = (u32)mb.BaseAddress + mb.RegionSize) {
            u32 base = (u32)mb.BaseAddress, size = mb.RegionSize;
            if (mb.State != MEM_COMMIT || mb.Type == MEM_IMAGE || mb.Protect & (PAGE_GUARD | PAGE_NOACCESS) || !(mb.Protect & 0xEE)) continue;
            if (base < 0x19BD000 && base + size > 0x400000 || base < dllHi && base + size > dllLo || total + size > 0x10000000) continue;
            fwrite(&base, 4, 1, g); fwrite(&size, 4, 1, g); fwrite((void *)base, 1, size, g); total += size;
        }
        fclose(g);
        ExitProcess(0);
    }
    if (getenv("DT_FPU")) fpuMode = (unsigned short)strtoul(getenv("DT_FPU"), 0, 16);
    if (getenv("DT_STRICT")) strict = true;
    if (getenv("DT_ULPS")) nearUlps = strtoul(getenv("DT_ULPS"), 0, 10);
    if (getenv("DT_WILD")) run(0x0131DB41, 0);           // _cfltcvt_init: the original can write numbers with a point
    patience = 100;
    if (getenv("DT_WILD")) { redirect_all(getenv("DT_ORGTHROW"), 0, thrown); redirect_all(getenv("DT_CPYTHROW"), (u32)h, thrown); }
    void *pool = getenv("DT_CPYPOOL") ? (void *)((u32)h + atoi_hex(getenv("DT_CPYPOOL"))) : 0;
    if (pool) edge = (u32)pool + 0x7FFFFFFC;
    FILE *l = fopen(argv[3], "r"), *o = fopen(argv[4], "w"); static char line[400000]; u32 va, rva;
    fprintf(o, "va\tdecided\tsame\tmemory\tpop\tone_faults\teax_differs\tdetail\tfillings\tactive\tone_takes\n");
    FILE *cov = 0; cover_load(); if (coverFirst.size()) { char cn[600]; sprintf(cn, "%s.cov", argv[4]); cov = fopen(cn, "a"); }
    FILE *trace = 0; if (getenv("DT_TRACE")) { char tn[600]; sprintf(tn, "%s.trace", argv[4]); trace = fopen(tn, "a"); }
    static u32 ptdWas[2][0x200]; memcpy(ptdWas, ptd_, sizeof ptd_);
    // The constants of the original lie in memory of our own: a stray write there would change them for every later function.
    if (!getenv("DT_KEEP")) { watch_data(0x400000); watch_data(0x400000, ".rdata"); watch_data((u32)h); watch(permLo, perm); }
    // the copy for the check at the end is read-only too: otherwise a stray write into it looks like changed code
    const u32 codeSize = 0x15DC000 - 0x401000; char *codeWas = (char *)VirtualAlloc(0, codeSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    memcpy(codeWas, (void *)0x401000, codeSize); { DWORD o; VirtualProtect(codeWas, codeSize, PAGE_READONLY, &o); }
    codeLo[1] = (u32)h + 0x1000; codeHi[1] = codeLo[1] + IMAGE_FIRST_SECTION((IMAGE_NT_HEADERS32 *)((u32)h + ((IMAGE_DOS_HEADER *)h)->e_lfanew))->Misc.VirtualSize;
    while (fgets(line, sizeof line, l)) {
        if (sscanf(line, "%x %x", &va, &rva) != 2) continue;
        code_writable(true); put_back(); stand_in(strchr(line, ';'), (u32)h); code_writable(false); cover_function(va);
        u32 mask = 0; int dec = 0, same = 0, mem = 0, pop = 0, one = 0, ax = 0, tout = 0, act = 0, lone = 0; char det[300] = "", wildText[200];
        const int last = getenv("DT_WILD") ? 33 + 21 : 33;
        // empty containers and small valid trees first: random memory often ends in an endless loop or recursion
        static const int order[21] = {1, 2, 40, 41, 42, 4, 5, 9, 11, 12, 13, 14, 15, 16, 17, 0, 3, 6, 7, 8, 10};
        const bool only = last > 33 && !strcmp(getenv("DT_WILD"), "only");      // skip the other stages, for functions they hardly reach
        static const bool shapes = getenv("DT_SHAPES") != 0, number = getenv("DT_NUMBERS") != 0;
        auto attempt = [&](int step, int seed) -> void {
            fill(seed); quiet_block(); patch_bytes(0, fresh, 0, ARENA); patch_bytes(1, (void *)args, 0, 32);
            at_[0] = 2; at_[1] = seed; goneN = 0;
            first_state(); memcpy(ptd_, ptdWas, sizeof ptd_);
            fill_globals(); side_ = 0; cover_arm(); Res a = run(va, seed); cover_disarm(); cover_bases(step, seed); memcpy(after, arena, ALL); keep_globals(); if (wild_) wild_keep();
            if (a.state == 2) { ++tout; if (!det[0] || !strncmp(det, "both", 4)) sprintf(det, "loops at %08X", a.at); return; }
            u32 where = faultData; at_[0] = 3;
            if (pool) memset(pool, 0, 16 * 4);             // our node pool must not hand out memory of an earlier function
            if (edgeMade) *(u32 *)edge = 0;
            side_ = 1; Res c = run((u32)h + rva, seed); side_ = 0; int calls = 0; if (!a.state && !c.state && (siteN || slotN || globalN)) calls = compare_calls(seed);
            int apart = wild_ && !a.state && !c.state ? wild_compare(seed, wildText) : 0; if (wild_) wild_drop(1);
            if (!c.state) c.back += listed((u32 *)pool);
            // both stopped: say where, the row stays undecided unless another filling gets through
            if (trace && (a.state || c.state)) { fprintf(trace, "%08X seed %d calls %d %d: %d at %08X on %08X, copy %d at %08X on %08X\n", va, seed, logN[0], logN[1], a.state, a.at, where, c.state, c.at ? c.at - (u32)h : 0, faultData); fflush(trace); }
            if (a.state && c.state) { if (!det[0] || !strncmp(det, "both", 4) && seed < 12) sprintf(det, "both stop at %08X on %08X, copy %08X on %08X", a.at, where, c.at ? c.at - (u32)h : 0, faultData); return; }
            if (!a.state && !c.state && a.ended != c.ended) {
                ++one; if (!det[0]) sprintf(det, "seed %d original ends by %u, copy by %u", seed, a.ended, c.ended);
                return;
            }
            if (a.ended == 3 && a.on != c.on) { a.pop = a.on; c.pop = c.on; }
            if (a.state != c.state) {
                ++one; if (!det[0]) sprintf(det, "seed %d original %d at %08X copy %d at %08X", seed, a.state, a.at, c.state, c.at ? c.at - (u32)h : 0);
                return;
            }
            ++dec; int bad = 0; if (!strncmp(det, "both", 4) || !strncmp(det, "loops", 5)) det[0] = 0;
            if (calls) { if (!mem++ && !det[0]) strcpy(det, callText); bad = 1; }
            if (apart) { if (!mem++) strcpy(det, wildText); bad = 1; }
            // runs in which the original did something to memory, and runs in which only one side took any
            if (memcmp(after, fresh, ARENA) || a.top > ARENA || a.back) ++act;
            if ((a.top > ARENA) != (c.top > ARENA)) ++lone;
            if (a.pop != c.pop) { ++pop; bad = 1; if (!det[0]) sprintf(det, "seed %d removes %u and %u", seed, a.pop, c.pop); }
            for (u32 i = 0, n = (a.top == c.top ? ALL : ARENA) / 4; i < n; ++i) if (after[i] != arena[i] && !was_freed((u32)arena + i * 4) && !near_(after[i], arena[i]) && !moved(after[i], arena[i]) && !(a.top != c.top && heap_(after[i]) && heap_(arena[i])) && !empty_(after[i], arena[i], i < ARENA / 4 ? fresh[i] : 0xCDCDCDCD) && !(after[i] >= 0x401000 && after[i] < 0x1B00000 && arena[i] >= dllLo && arena[i] < dllHi)) {   // two addresses inside the images: a vtable, a text
                if (!mem++) sprintf(det, "seed %d offset %X: %08X and %08X, was %08X", seed, i * 4, after[i], arena[i], i < ARENA / 4 ? fresh[i] : 0xCDCDCDCD);
                bad = 1; break;
            }
            // where the amounts differ the blocks lie at different places: compare them along the pointers
            char apartText[200]; bool content = a.top != c.top && !a.ended && !follow(a, c, after, seed, apartText);
            if (content) { if (!bad) ++mem; strcpy(det, apartText); bad = 1; }
            if (a.fpu != c.fpu || a.fpu && !close_(a.st, c.st)) {
                if (!mem++) sprintf(det, "seed %d st0 %d %g and %d %g", seed, a.fpu, a.st, c.fpu, c.st);
                bad = 1;
            } else if (!a.fpu && a.eax != c.eax && !moved(a.eax, c.eax) && !(a.top != c.top && heap_(a.eax) && heap_(c.eax)) && !(a.eax >= 0x401000 && a.eax < 0x1B00000 && c.eax >= dllLo && c.eax < dllHi)) { ++ax; if (!det[0]) sprintf(det, "seed %d eax %08X and %08X", seed, a.eax, c.eax); }
            // sizes tell apart instances that do the same with elements of another size
            if (a.ended) c.top = a.top, c.back = a.back;
            if (!(wild_ || strstr(det, "content") ? det[0] : strstr(det, "takes") || strstr(det, "gives")) && a.top != c.top) sprintf(det, "seed %d takes %u and %u bytes", seed, a.top - ARENA, c.top - ARENA);
            if (a.back != c.back && c.back < 0x1000000 && !strstr(det, "gives") && !strstr(det, "content")) sprintf(det, "seed %d gives back %u and %u bytes", seed, a.back, c.back);
            if (!bad) { ++same; cover_count(); } else mask |= 1u << (seed >= 60 ? step : seed >= 40 ? seed - 22 : seed);
        };
        patchN = 0;
        if (number) { for (int step = 0; step < 32 && tout < 4; ++step) attempt(step, 100 + step); }
        else for (int step = shapes ? 0 : only ? 33 : 0; shapes ? step < 35 : step < last && (tout < 6 || step < 33); ++step) {     // the last twelve only when the others say little
            if (!shapes && step < 33 && tout > 1) step = 33;
            if (!shapes && step == 18 && dec > 2) step = 30;
            if (step >= 33 && dec > (only ? 5 : 0)) break;
            if (step == 33) { if (last == 33) break; det[0] = 0; tout = one = 0; }
            wild_ = soft = step >= 33; const int seed = shapes ? (step < 8 ? 60 + step : 62 + step) : wild_ ? order[step - 33] : step;
            attempt(step, seed);
        }
        if (cov && coverN) {
            // the search: every open branch in turn, one value at a time, until nothing new is reached
            const u32 first = covered(); const int kept[9] = {dec, same, mem, pop, one, ax, tout, act, lone}; const u32 keptMask = mask; char keptText[300]; strcpy(keptText, det);
            static int next[WAYS]; memset(next, 0, wayN * sizeof *next); int runs = 0, slow = 0, notes = 0, nulls = 0; static char note[8][700]; static const int most = getenv("DT_FIND") ? atoi(getenv("DT_FIND")) : 0;
            for (bool more = true; more && runs < most && slow < 6;) {
                more = false;
                for (u32 i = 0; i < wayN && runs < most && slow < 6; ++i) {
                    Patch p; int got = 0; if (!open_way(i)) continue;
                    while ((got = candidate(i, next[i], p)) == 0) ++next[i];
                    if (got < 0) continue;
                    const Base &b = bases[i][next[i]++ / 20]; more = true; ++runs;
                    patchN = b.n; memcpy(patches, b.p, b.n * sizeof *patches); patches[patchN++] = p;
                    wild_ = soft = getenv("DT_WILD") != 0; det[0] = 0; mem = pop = one = ax = tout = 0;
                    nullN[0] = nullN[1] = 0; attempt(b.step, b.seed); slow += tout;
                    if ((mem || pop || one || ax) && notes < 8 && (!nullN[0] && !nullN[1] || nulls++ < 2)) {
                        char *t = note[notes]; t += sprintf(t, "%s%s %s [step %d", nullN[0] || nullN[1] ? "null-" : "", mem ? "mem" : pop ? "pop" : one ? "one" : "eax", det, b.step);
                        for (int k = 0; k < patchN; ++k) t += sprintf(t, " %u:%X:%u=%X", patches[k].kind, patches[k].at, patches[k].size, patches[k].value);
                        strcpy(t, "]"); bool again = false; for (int k = 0; k < notes; ++k) again |= !strncmp(note[k], note[notes], 30); if (!again) ++notes;
                    }
                }
            }
            patchN = 0; dec = kept[0]; same = kept[1]; mem = kept[2]; pop = kept[3]; one = kept[4]; ax = kept[5]; tout = kept[6]; act = kept[7]; lone = kept[8]; mask = keptMask; strcpy(det, keptText);
            fprintf(cov, "%08X\t%u\t%u\t%u\t%d\t", va, coverN, first, covered(), runs); for (u32 i = 0; i < coverN; ++i) if (!coverSeen[i]) fprintf(cov, "%X ", coverAt[i] - va);
            fprintf(cov, "\t"); for (int k = 0; k < notes; ++k) fprintf(cov, "%s | ", note[k]); fprintf(cov, "\n"); fflush(cov);
        }
        fprintf(o, "%08X\t%d\t%d\t%d\t%d\t%d\t%d\t%s\t%05X\t%d\t%d\n", va, dec, same, mem, pop, one, ax, det, mask, act, lone); fflush(o);
    }
    { code_writable(true); put_back(); u32 changed = 0, where = 0; for (u32 i = 0; i < codeSize; ++i) if (codeWas[i] != ((char *)0x401000)[i]) { ++changed; where = 0x401000 + i; }
      if (changed) { char cn[600]; sprintf(cn, "%s.code", argv[4]); if (FILE *c = fopen(cn, "w")) { fprintf(c, "%u bytes of code changed, last at %08X\n", changed, where); fclose(c); } } }
    fclose(o); ExitProcess(0);
}
