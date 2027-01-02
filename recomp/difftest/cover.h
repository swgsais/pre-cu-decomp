// Which blocks of the original ran in a comparison that came out equal, and a search for the blocks that did not. An
// equal result says nothing about a branch that was never taken. DT_COVER names a file made by tools/python/code_blocks.py.
//
// A block that has not counted yet starts with a breakpoint during a run of the original. The first hit puts the byte
// back, so a run costs one exception for each new block. Branches with a side that never ran get breakpoints too: where
// their two values are loaded and where they are compared. The search (DT_FIND) then repeats a run that reached such a
// branch with another value at the place it was loaded from, and compares both sides again.
struct Operand { u32 type, base, index, scale, disp, size; };
struct Branch { u32 at, kind, taken, fall; Operand a, b; u32 srcA; Operand from; u32 srcB; Operand fromB; u32 rest[2]; };   // as in the file
struct Seen { bool hit, hitA, hitB; u32 a, b, memA, memB, callA, nthA, callB, nthB; };      // values, and where they were loaded from
struct Base { int step, seed, n; Patch p[10]; Seen s; };
struct Point { u32 at; int block, use; unsigned char was; bool armed, hit; };
struct Use { int branch, role, next; };                // role 0 the compare, 1 and 2 the places of the two values
static const u32 BLOCKS = 0x4000, WAYS = 0x2000;
static std::vector<u32> coverAll, coverFirst;          // the file, and where each function starts in it
static u32 *coverAt; static u32 coverN, wayN, pointN, useN; static Branch *ways;
static unsigned char coverSeen[BLOCKS]; static int sideA[WAYS], sideB[WAYS], baseN[WAYS]; static Base bases[WAYS][2]; static Seen seen_[WAYS];
static Point points[BLOCKS + 3 * WAYS]; static Use uses[3 * WAYS]; static bool coverOn;
static void cover_load() {
    FILE *f = getenv("DT_COVER") ? fopen(getenv("DT_COVER"), "rb") : 0; if (!f) return;
    fseek(f, 0, SEEK_END); coverAll.resize(ftell(f) / 4); rewind(f); fread(&coverAll[0], 4, coverAll.size(), f); fclose(f);
    for (u32 i = 0; i + 2 < coverAll.size(); i += 3 + coverAll[i + 1] + 32 * coverAll[i + 2]) coverFirst.push_back(i);
}
static int block_at(u32 a) {
    u32 lo = 0, hi = coverN; while (lo < hi) { u32 m = (lo + hi) / 2; if (coverAt[m] < a) lo = m + 1; else hi = m; }
    return lo < coverN && coverAt[lo] == a ? (int)lo : -1;
}
static int __cdecl by_address(const void *a, const void *b) { u32 x = ((Point *)a)->at, y = ((Point *)b)->at; return x < y ? -1 : x > y; }
static void cover_function(u32 va) {
    coverN = wayN = pointN = useN = 0; u32 lo = 0, hi = coverFirst.size();
    while (lo < hi) { u32 m = (lo + hi) / 2; if (coverAll[coverFirst[m]] < va) lo = m + 1; else hi = m; }
    if (lo == coverFirst.size() || coverAll[coverFirst[lo]] != va) return;
    u32 *q = &coverAll[coverFirst[lo]]; if (q[1] > BLOCKS || q[2] > WAYS) return;
    coverN = q[1]; wayN = q[2]; coverAt = q + 3; ways = (Branch *)(coverAt + coverN); memset(coverSeen, 0, coverN); memset(baseN, 0, wayN * sizeof *baseN);
    for (u32 i = 0; i < coverN; ++i) { Point p = {coverAt[i], (int)i, -1}; points[pointN++] = p; }
    for (u32 i = 0; i < wayN; ++i) {
        sideA[i] = block_at(ways[i].taken); sideB[i] = block_at(ways[i].fall);
        const u32 at[3] = {ways[i].at, ways[i].srcA, ways[i].srcB};
        for (int k = 0; k < 3; ++k) if (at[k]) { Use u = {(int)i, k, -1}; uses[useN] = u; Point p = {at[k], -1, (int)useN++}; points[pointN++] = p; }
    }
    qsort(points, pointN, sizeof *points, by_address);
    u32 n = 0;                                         // one point for each address
    for (u32 i = 0; i < pointN; ++i) {
        if (!n || points[n - 1].at != points[i].at) { points[n++] = points[i]; continue; }
        Point &p = points[n - 1]; if (points[i].block >= 0) p.block = points[i].block;
        if (points[i].use >= 0) { uses[points[i].use].next = p.use; p.use = points[i].use; }
    }
    pointN = n;
}
static bool open_way(int i) { return sideA[i] >= 0 && !coverSeen[sideA[i]] || sideB[i] >= 0 && !coverSeen[sideB[i]]; }
static void cover_arm() {
    memset(seen_, 0, wayN * sizeof *seen_);
    if (pointN) code_writable(true, points[0].at, points[pointN - 1].at + 1);
    for (u32 i = 0; i < pointN; ++i) {
        Point &p = points[i]; p.hit = false; p.armed = p.block >= 0 && !coverSeen[p.block];
        for (int u = p.use; u >= 0 && !p.armed; u = uses[u].next) p.armed = baseN[uses[u].branch] < 2 && open_way(uses[u].branch);
        if (p.armed) { p.was = *(unsigned char *)p.at; *(unsigned char *)p.at = 0xCC; }
    }
    if (pointN) code_writable(false, points[0].at, points[pointN - 1].at + 1);
    coverOn = pointN != 0;
}
static void cover_disarm() {
    if (coverOn) {
        code_writable(true, points[0].at, points[pointN - 1].at + 1);
        for (u32 i = 0; i < pointN; ++i) if (points[i].armed && !points[i].hit) *(unsigned char *)points[i].at = points[i].was;
        code_writable(false, points[0].at, points[pointN - 1].at + 1);
    }
    coverOn = false;
}
static u32 register_(const CONTEXT &c, u32 r) { const u32 v[8] = {c.Eax, c.Ecx, c.Edx, c.Ebx, c.Esp, c.Ebp, c.Esi, c.Edi}; return r < 8 ? v[r] : 0; }
static u32 place(const CONTEXT &c, const Operand &o) { return register_(c, o.base) + register_(c, o.index) * o.scale + o.disp; }
static bool readable(u32 a) {
    if (a >= (u32)arena && a < (u32)arena + ALL || on_stack(a)) return true;
    MEMORY_BASIC_INFORMATION m; return VirtualQuery((void *)a, &m, sizeof m) && m.State == MEM_COMMIT && !(m.Protect & (PAGE_NOACCESS | PAGE_GUARD)) && ((a & 0xFFF) < 0xFF8);
}
static u32 value_of(const CONTEXT &c, const Operand &o) {
    u32 v = 0;
    if (o.type == 1) v = register_(c, o.base); else if (o.type == 3) v = o.disp; else if (o.type == 2) { u32 a = place(c, o); if (readable(a)) v = *(u32 *)a; }
    return o.size == 1 ? v & 0xFF : o.size == 2 ? v & 0xFFFF : v;
}
static bool cover_hit(EXCEPTION_POINTERS *e) {
    if (!coverOn || e->ExceptionRecord->ExceptionCode != EXCEPTION_BREAKPOINT) return false;
    const u32 ip = (u32)e->ExceptionRecord->ExceptionAddress; u32 lo = 0, hi = pointN; CONTEXT &c = *e->ContextRecord;
    while (lo < hi) { u32 m = (lo + hi) / 2; if (points[m].at < ip) lo = m + 1; else hi = m; }
    if (lo == pointN || points[lo].at != ip || !points[lo].armed || points[lo].hit) return false;
    Point &p = points[lo]; code_writable(true, ip, ip + 1); *(unsigned char *)ip = p.was; code_writable(false, ip, ip + 1); p.hit = true; c.Eip = ip;
    for (int u = p.use; u >= 0; u = uses[u].next) {
        Seen &s = seen_[uses[u].branch]; const Branch &w = ways[uses[u].branch];
        if (uses[u].role == 1) { s.hitA = true; s.callA = lastCall; s.nthA = lastNth; if (w.from.type != 4) s.memA = place(c, w.from); }
        if (uses[u].role == 2) { s.hitB = true; s.callB = lastCall; s.nthB = lastNth; if (w.fromB.type != 4) s.memB = place(c, w.fromB); }
        if (uses[u].role == 0) { s.hit = true; s.a = value_of(c, w.a); s.b = value_of(c, w.b); }
    }
    return true;
}
static void cover_count() { for (u32 i = 0; i < pointN; ++i) if (points[i].hit && points[i].block >= 0) coverSeen[points[i].block] = 1; }
static void cover_bases(int step, int seed) {
    for (u32 i = 0; i < wayN; ++i) if (seen_[i].hit && baseN[i] < 2 && open_way(i) && patchN < 9) {
        Base &b = bases[i][baseN[i]]; if (baseN[i] && bases[i][0].seed == seed && seed < 18) continue;
        b.step = step; b.seed = seed; b.n = patchN; memcpy(b.p, patches, patchN * sizeof *patches); b.s = seen_[i]; ++baseN[i];
    }
}
// the change that gives the loaded value v, false when its place cannot be set
static bool change(const Operand &from, u32 at, bool hit, u32 mem, u32 call, u32 nth, u32 v, Patch &p) {
    if (!hit || !from.type) return false;
    p.value = v; p.size = from.size > 4 ? 4 : from.size ? from.size : 4;
    if (from.type == 4) {
        bool known = false; for (int i = 0; i < siteN && !known; ++i) known = sites[i].at + sites[i].size == at;
        for (int i = 0; i < slotN && !known; ++i) known = slots[i].back == at;
        p.kind = 2; p.at = call; p.size = nth; return known;
    }
    if (mem - (u32)arena < ARENA) { p.kind = 0; p.at = mem - (u32)arena; return true; }
    if (mem - startEsp < 32) { p.kind = 1; p.at = mem - startEsp; return true; }
    for (int i = 0; i < globalN; ++i) if (globals[i].a == mem) { p.kind = 3; p.at = mem; return true; }
    if (wild_ && mem >= 0x10000 && !on_stack(mem) && !in_original(mem) && !in_copy(mem) && mem - (u32)arena >= ALL) { p.kind = 4; p.at = mem & ~3u; if (mem & 3) return false; return true; }
    return false;
}
static u32 float_step(u32 v, float d) { float f = *(float *)&v; if (!(f > -1e30f && f < 1e30f)) f = 0; f += d; return *(u32 *)&f; }
// candidate number k for a branch: another value for what it compares
static int candidate(int i, int k, Patch &p) {          // 1 a change, 0 nothing at this number, -1 no more
    const int half = 10; if (k >= half * 4) return -1;
    const Branch &w = ways[i]; const int which = k / (half * 2); if (which >= baseN[i]) return -1;
    const Seen &s = bases[i][which].s; const bool second = k / half % 2 != 0; const int n = k % half;
    const Operand &from = second ? w.fromB : w.from; const u32 now = second ? s.b : s.a, other = second ? s.a : s.b; u32 v;
    if (second && w.kind) { if (w.kind != 2) return 0; }
    const u32 quiet = (u32)arena + QUIET + (i * 0x40 + n * 0x380) % 0xE00;
    const u32 object = object_(mix(i * 31 + n, 3)), apart = other - (u32)arena < ALL ? 0x40 : 1;
    if (from.type == 5) { const u32 c[half] = {now + 0x400, now ? 0 : 1, now + 4, now - 4, other + 1, other, other - 1, now + 0x80, now - 0x80, now + 0x1000}; v = c[n]; }
    else if (w.kind == 2) { if (n > 4) return 0; v = n == 0 ? other : n == 1 ? float_step(other, 1) : n == 2 ? float_step(other, -1) : n == 3 ? float_step(other, 1000) : float_step(other, -1000); }
    else if (!w.kind) { const u32 c[half] = {other, other + apart, other - apart, 0, 1, object, quiet, 0x80000000, other + 0x400, 0x7FFFFFFF}; v = c[n]; }
    else { const bool mask = w.b.type == 3; const u32 m = w.b.disp;
           const u32 c[half] = {mask ? m : now ? 0 : quiet, mask ? ~m : 1, 0, mask ? m & (0 - m) : 0x80000000, 2, object, 0xFFFFFFFF, 3, 4, quiet}; v = c[n]; }
    if (w.kind != 2 && from.size < 4 && from.size) v &= from.size == 1 ? 0xFF : 0xFFFF;
    if (from.size == 1 && v > 1 && (w.kind == 1 && w.b.type != 3 || !w.kind && other < 2)) return 0;      // a truth value: the two compilers test others differently
    if (v == now) return 0;
    return change(from, second ? w.srcB : w.srcA, second ? s.hitB : s.hitA, second ? s.memB : s.memA, second ? s.callB : s.callA, second ? s.nthB : s.nthA, v, p);
}
static u32 covered() { u32 n = 0; for (u32 i = 0; i < coverN; ++i) n += coverSeen[i]; return n; }
