// Memory on demand, included by difftest.cpp. When every filling stops at a pointer that leads nowhere, the
// function runs again and a page appears wherever it reads or writes. What the page holds depends only on its
// address and the filling, so both sides see the same. An access through a null pointer is moved to a page of
// its own by changing the base register of the instruction.
static const int PAGES = 192; static const u32 PAGE = 0x1000, LOW = 0x48000000;
struct Page { u32 at; };
static bool wild_; static int nullN[2]; static Page pages[2][PAGES]; static int pageN[2];
static u32 *kept;                                       // the original's pages after its run
static bool wild_calm() { return seed_ == 1 || seed_ == 2 || seed_ == 4 || seed_ == 5 || seed_ == 9 || seed_ == 11; }
static u32 wild_word(u32 at) {
    u32 set; if (patched(4, at, 0, set)) return set;
    // in the calm fillings four words in a row lead to the same small block: every container is empty
    if (seed_ >= 40) return (u32)arena + ((at >> 4) * 2654435761u >> 26) * 512;      // the start of a way that ends
    if (wild_calm()) { u32 g = (at >> 4) * 2654435761u + seed_ * 40503u; g ^= g >> 15; return (u32)arena + (0x200 + g % 0x1F0) * 64; }
    u32 h = at * 2654435761u + seed_ * 40503u; h ^= h >> 15; h *= 1274126177u; h ^= h >> 13;
    u32 k = (h >> 24) % 16, o = h & 0xFFFF;
    // the low byte also serves as a truth value, and the two compilers test one that is neither 0 nor 1 differently
    return k < 9 ? (u32)arena + (o & (ARENA - 0x200) & ~3u) : k < 13 ? (o & 1) : k < 14 ? (o & 7) : 0x3F800000u + (o << 6 & ~0xFFu);
}
static bool wild_page(u32 d) {
    u32 at = d & ~(PAGE - 1); int &n = pageN[side_];
    if (n == PAGES || at < 0x10000 || at >= 0xFFFE0000 || in_original(d) || in_copy(d)) return false;
    MEMORY_BASIC_INFORMATION m; if (!VirtualQuery((void *)at, &m, sizeof m) || m.State == MEM_COMMIT) return false;
    bool own = false; for (int i = 0; i < n; ++i) own |= !((pages[side_][i].at ^ at) >> 16);
    if (m.State == MEM_RESERVE && !own) return false;     // someone else's, a stack for example
    if (m.State == MEM_FREE && !VirtualAlloc((void *)(at & 0xFFFF0000), 0x10000, MEM_RESERVE, PAGE_READWRITE)) return false;
    if (!VirtualAlloc((void *)at, PAGE, MEM_COMMIT, PAGE_READWRITE)) return false;
    for (u32 i = 0; i < PAGE; i += 4) *(u32 *)(at + i) = wild_word(at + i);
    pages[side_][n++].at = at; return true;
}
// the base register of the instruction at ip, 0 when it has none
static DWORD *base_of(CONTEXT &c) {
    unsigned char *q = (unsigned char *)c.Eip;
    while (*q == 0x66 || *q == 0xF2 || *q == 0xF3) ++q;
    DWORD *const reg[8] = {&c.Eax, &c.Ecx, &c.Edx, &c.Ebx, &c.Esp, &c.Ebp, &c.Esi, &c.Edi};
    if (*q >= 0xA4 && *q <= 0xA7) return (u32)c.Esi < 0x10000 ? &c.Esi : &c.Edi;
    if (*q >= 0xAA && *q <= 0xAF) return *q == 0xAC || *q == 0xAD ? &c.Esi : &c.Edi;
    if (*q == 0x0F) { ++q; if (*q == 0x38 || *q == 0x3A) ++q; } else if (*q >= 0x50 && *q < 0x60 || *q >= 0xA0 && *q < 0xA4) return 0;
    unsigned char m = q[1]; int mod = m >> 6, rm = m & 7;
    if (mod == 3) return 0;
    if (rm == 4) { int b = q[2] & 7, x = q[2] >> 3 & 7; if (b == 5 && !mod) return x == 4 ? 0 : reg[x]; return b == 4 ? 0 : reg[b]; }
    return rm == 5 && !mod ? 0 : reg[rm];
}
// Our node pool has its release inline: a block of 0 bytes goes to list -1, half the address space further on.
// The original calls a function for it, which the test replaces. That one word is given and never compared.
static u32 edge; static bool edgeMade;
static bool wild_access(EXCEPTION_POINTERS *p) {
    CONTEXT &c = *p->ContextRecord; EXCEPTION_RECORD &e = *p->ExceptionRecord;
    if (edge && !edgeMade && e.ExceptionCode == EXCEPTION_ACCESS_VIOLATION && (u32)e.ExceptionInformation[1] == edge && in_copy(c.Eip)) {
        edgeMade = VirtualAlloc((void *)(edge & 0xFFFF0000), 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) != 0;
        return edgeMade;
    }
    if (!wild_ || e.ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return false;
    u32 d = (u32)e.ExceptionInformation[1];
    if (d == c.Eip || !in_original(c.Eip) && !in_copy(c.Eip)) return false;
    if (d >= 0x10000) return wild_page(d);
    DWORD *b = base_of(c); if (!b || *b >= 0x10000) return false;
    ++nullN[side_]; *b = (*b & ~3u) + LOW; return true;                              // the next try finds no page there and makes one
}
static void wild_drop(int side) {
    for (int i = 0; i < pageN[side]; ++i) VirtualFree((void *)(pages[side][i].at & 0xFFFF0000), 0, MEM_RELEASE);
}
static void wild_keep() {
    if (!kept) kept = (u32 *)VirtualAlloc(0, PAGES * PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    for (int i = 0; i < pageN[0]; ++i) memcpy(kept + i * PAGE / 4, (void *)pages[0][i].at, PAGE);
    wild_drop(0);
}
static bool other_word(u32 a, u32 b, u32 was);
// pages only one side touched count as well: the other side left them as they were
static int wild_compare(int seed, char *text) {
    int bad = 0;
    for (int side = 0; side < 2 && !bad; ++side) for (int i = 0; i < pageN[side] && !bad; ++i) {
        u32 at = pages[side][i].at; int k = 0; while (k < pageN[!side] && pages[!side][k].at != at) ++k;
        const bool both = k < pageN[!side]; if (side && both) continue;
        if (at == 0x11111000 || at == 0x22222000 || at == 0x33333000) continue;     // through a register nobody set
        for (u32 w = 0; w < PAGE / 4; ++w) {
            u32 was = wild_word(at + w * 4), v = side ? ((u32 *)at)[w] : kept[i * PAGE / 4 + w], o = !both ? was : ((u32 *)at)[w];
            u32 a = side ? o : v, b = side ? v : o;
            if (a != b && !was_freed(at + w * 4) && other_word(a, b, was)) { sprintf(text, "seed %d wild %08X: %08X and %08X, was %08X", seed, at + w * 4, a, b, was); bad = 1; break; }
        }
    }
    return bad;
}
