// Stand-ins for calls, included by difftest.cpp. Both sides make the call at a listed place; it is noted with
// its arguments and answered with the same value on both sides.
struct Site { u32 at, id; int pop, size; bool member; char ret, spec[14]; unsigned char old[6]; };
struct Slot { u32 back, id; int pop; char ret; };
struct Global { u32 a, b, wasA, wasB, after; bool filled; };
struct Call { u32 id, self, a[12]; int n; char spec[14]; bool member; };
static const int SITES = 4000, CALLS = 400;
static Site sites[SITES]; static Slot slots[SITES]; static Global globals[SITES];
static int siteN, slotN, globalN, logN[2], side_, seed_;
static Call logs[2][CALLS];
static unsigned char *thunks;
static u32 sEsp, sEcx, sEax, sEdx, sEdxIn, sBack, sPop, sFloat, vTarget; static double sNumber;
static char callText[300];

static bool on_stack(u32 v) { return v > savedEsp - 0xF0000 && v < savedEsp + 0x100; }
static u32 mix(u32 id, int nth) { u32 h = id * 2654435761u + nth * 40503u + seed_ * 7919u; h ^= h >> 13; h *= 1274126177u; return h ^ h >> 16; }

static bool inside(u32 v) { return !(v & 3) && v - (u32)arena < ARENA; }
// an object with a class table: its first word leads to memory whose words lead on
static u32 object_(u32 h) {
    u32 i = (h & (ARENA - 0x200)) / 4;
    for (u32 k = 0; k < 4000; ++k, i = (i + 1) % (ARENA / 4 - 0x80)) if (inside(fresh[i]) && inside(fresh[(fresh[i] - (u32)arena) / 4])) return (u32)arena + i * 4;
    return (u32)arena + (h & (ARENA - 0x200) & ~3u);
}
// notes the call and leaves the answer in sEax, sEdx, sNumber and sFloat
static void answer(u32 id, char ret, const char *spec, bool member, u32 self, u32 *sp, int words) {
    int &n = logN[side_];
    if (n >= CALLS) stop_here(2, 0);                   // a loop that never ends
    int nth = 0; for (int i = 0; i < n; ++i) nth += logs[side_][i].id == id;
    Call &c = logs[side_][n++]; c.id = id; c.member = member; c.self = member ? self : 0; strcpy(c.spec, spec); c.n = 0;
    if (*spec == '-') for (; c.n < words && c.n < 12; ++c.n) c.a[c.n] = sp[c.n];
    else for (; *spec && c.n < 11; ++spec) { c.a[c.n++] = *sp++; if (*spec == 'D' || *spec == 'Q') c.a[c.n++] = *sp++; }
    // DT_STEADY=1: the same answer each time, so that the order of two calls does not matter
    static const bool steady = getenv("DT_STEADY") != 0;
    u32 h = mix(id, steady ? 0 : nth); const bool many = nth > 7;
    // results through a reference to a plain number
    if (c.spec[0] != '-') { int k = 0; for (const char *q = c.spec; *q; ++q, ++k) { u32 v = c.a[k];
        if (*q == 'O' && !(v & 3) && (on_stack(v) || v - (u32)arena < ALL)) *(u32 *)v = many ? 0 : h % 4; 
        if (*q == 'W' && q[1] == '4' && c.a[k + 1] <= 64 && (on_stack(v) || v - (u32)arena < ALL - 64))      // a buffer and its size
            for (u32 b = 0; b < c.a[k + 1]; ++b) ((unsigned char *)v)[b] = many || b % 4 ? 0 : (h >> b % 24) % 4;
        if (*q == 'D' || *q == 'Q') ++k; } }
    sFloat = 0; sEdx = 0;
    switch (ret) {
    case 'F': case 'D': sFloat = 1; sNumber = (h % 64) / 16.0; sEax = 0x77777777; break;
    case '1': sEax = many ? 0 : h & 1; break;
    case '2': case '4': case 'Q': sEax = many ? 0 : h % 4; break;
    case 'S': sEax = self; break;
    case 'V': sEax = 0x77777777; break;
    case 'a': case 'b': case 'c': case 'd': {          // floats in the room that the caller gives
        static const int words_[] = {2, 3, 4, 12}; u32 v = c.a[0]; sEax = v;
        if (!(v & 3) && (on_stack(v) || v - (u32)arena < ALL - 64)) for (int i = 0; i < words_[ret - 'a']; ++i) ((float *)v)[i] = (mix(id, (steady ? 0 : nth * 16) + i) % 64) / 16.0f;
        break; }
    default: sEax = many ? 0 : object_(h);
    }
    lastCall = id; lastNth = nth; u32 other; if (patched(2, id, nth, other)) sEax = other;
}
static void __cdecl stand(void) {
    u32 *p = (u32 *)sEsp; Site &s = sites[p[0]]; sPop = s.pop;
    answer(s.id, s.ret, s.spec, s.member, sEcx, p + 2, s.pop / 4);
    if (s.ret != 'Q') sEdx = sEdxIn;                   // the original's compiler goes on using ecx and edx after a call that leaves them alone
    sBack = p[1];
}
static __declspec(naked) void common() {
    __asm { mov sEcx, ecx
            mov sEdxIn, edx
            mov sEsp, esp
            cld
            call stand
            cmp sFloat, 0
            je plain
            fld sNumber
        plain:
            mov eax, sEax
            mov edx, sEdx
            mov esp, sEsp
            mov ecx, sEcx
            add esp, 8
            add esp, sPop
            jmp sBack }
}
static __declspec(naked) void float_back() { __asm { fld sNumber
                                                     jmp vTarget } }
static bool virtual_call(EXCEPTION_POINTERS *p) {
    CONTEXT &c = *p->ContextRecord; EXCEPTION_RECORD &e = *p->ExceptionRecord;
    if (!slotN || e.ExceptionCode != EXCEPTION_ACCESS_VIOLATION || (u32)e.ExceptionInformation[1] != c.Eip || !on_stack(c.Esp)) return false;
    u32 *sp = (u32 *)c.Esp;
    for (int i = 0; i < slotN; ++i) if (slots[i].back == sp[0] || slots[i].back == 1 && c.Esp == startEsp - 4) {     // 1: a jump at the end of the function under test
        if (logN[side_] >= CALLS) {
            if (!soft) return false;
            ended = 2; resEsp = startEsp; resEax = resEdx = 0; fpu = 0; c.Esp = savedEsp; c.Eip = (u32)&recover; return true;
        }
        answer(slots[i].id ? slots[i].id : c.Eip, slots[i].ret, "-", slots[i].id != 0, c.Ecx, sp + 1, slots[i].pop / 4);
        c.Eax = sEax; if (slots[i].ret == 'Q') c.Edx = 0; c.Esp += 4 + slots[i].pop; vTarget = sp[0]; c.Eip = sFloat ? (u32)&float_back : vTarget;
        return true;
    }
    return false;
}

static bool filledNow;
static void restore_globals() {
    if (filledNow) for (int i = 0; i < globalN; ++i) { *(u32 *)globals[i].a = globals[i].wasA; *(u32 *)globals[i].b = globals[i].wasB; }
    filledNow = false;
}
static void put_back() {
    restore_globals();
    for (int i = siteN; i--;) memcpy((void *)sites[i].at, sites[i].old, sites[i].size);      // backwards: two may overlap
    siteN = slotN = globalN = 0;
}
static void stand_in(char *text, u32 copy) {
    if (!text) return;
    if (!thunks) {
        DWORD o; VirtualProtect((void *)(copy + 0x1000), 0x15D0000 - 0x1000, PAGE_EXECUTE_READWRITE, &o);
        thunks = (unsigned char *)VirtualAlloc(0, SITES * 10, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        for (u32 i = 0; i < SITES; ++i) { unsigned char *q = thunks + i * 10; *q = 0x68; *(u32 *)(q + 1) = i; q[5] = 0xE9; *(u32 *)(q + 6) = (u32)&common - (u32)q - 10; }
    }
    for (char *t = strtok(text, ";\r\n"); t; t = strtok(0, ";\r\n")) {
        char kind = *t, how[8] = "", spec[20] = ""; u32 at, id, pop;
        if (kind == 'G') { if (globalN < SITES && sscanf(t + 1, "%x %x", &at, &id) == 2) { globals[globalN].a = at; globals[globalN++].b = id + copy; } continue; }
        if (sscanf(t + 1, "%x %x %x %7s %19s", &at, &id, &pop, how, spec) != 5) continue;
        if (kind == 'C' || (kind == 'W' || kind == 'T') && at != 1 || kind == 'J' || kind == 'F') at += copy;
        // U, T: a call through any pointer, known by where it leads
        if (kind == 'V' || kind == 'W' || kind == 'U' || kind == 'T') { if (slotN < SITES) { Slot v = {at, id, (int)pop, how[1]}; slots[slotN++] = v; } continue; }
        if (siteN == SITES) continue;
        Site &s = sites[siteN]; s.at = at; s.id = id; s.pop = pop; s.member = how[0] == 'M'; s.ret = how[1]; strncpy(s.spec, spec, 13); s.spec[13] = 0;
        unsigned char *q = (unsigned char *)at; s.size = q[0] == 0xFF && kind != 'E' && kind != 'F' ? 6 : 5; memcpy(s.old, q, 6);
        bool jump = kind == 'E' || kind == 'F' || q[0] == 0xE9 || q[0] == 0xFF && q[1] == 0x25;
        q[0] = jump ? 0xE9 : 0xE8; *(u32 *)(q + 1) = (u32)thunks + siteN * 10 - at - 5; if (s.size == 6) q[5] = 0x90;
        ++siteN;
    }
}
// a global that is still zero after the start-up code of both sides holds an address in the test memory
static void fill_globals() {
    restore_globals(); filledNow = true;
    for (int i = 0; i < globalN; ++i) {
        Global &g = globals[i]; g.wasA = *(u32 *)g.a; g.wasB = *(u32 *)g.b; g.filled = !g.wasA && !g.wasB;
        if (g.filled) *(u32 *)g.a = *(u32 *)g.b = object_(mix(g.a, 0));
        u32 v; if (patched(3, g.a, 0, v)) { *(u32 *)g.a = *(u32 *)g.b = v; g.filled = true; }
    }
}
static void keep_globals() { for (int i = 0; i < globalN; ++i) globals[i].after = *(u32 *)globals[i].a; }

static bool in_original(u32 v) { return v >= 0x401000 && v < 0x1B00000; }
static bool in_copy(u32 v) { return v >= dllLo && v < dllHi; }
static bool near_(u32 a, u32 b), moved(u32 a, u32 b);
static bool same_text(u32 a, u32 b) {
    if (a < 0x15DC000) return true;
    const unsigned char *p = (unsigned char *)a, *q = (unsigned char *)b;
    for (int i = 0; i < 4; ++i) if (p[i] < 32 || p[i] > 126) return true;
    for (int i = 4; i < 40 && p[i]; ++i) if (p[i] < 32 && p[i] != '\n' || p[i] > 126) return !memcmp(p, q, 4);     // a tag of four letters
    return !strncmp((char *)p, (char *)q, 40);
}
static bool same_value(u32 a, u32 b, char kind) {
    if (kind == '1') return (a & 0xFF) == (b & 0xFF);
    if (kind == '2') return (a & 0xFFFF) == (b & 0xFFFF);
    if (a == b || on_stack(a) && on_stack(b) || near_(a, b) || moved(a, b)) return true;
    if (in_original(a) && in_copy(b)) return same_text(a, b);
    return kind == '-' && (a & 0xFF) == (b & 0xFF) && (a & 0xFF) < 2 && (on_stack(a) || a - (u32)arena >= ALL);    // a truth value in a larger word
}
static int compare_calls(int seed) {
    int bad = 0; static bool used[CALLS]; memset(used, 0, sizeof used); callText[0] = 0;
    const bool cut = ended == 2; const int first = cut ? CALLS - 60 : logN[0];      // both were stopped, not quite at the same place
    for (int i = 0; i < first && !bad; ++i) {
        Call &a = logs[0][i]; int j = 0; while (j < logN[1] && (used[j] || logs[1][j].id != a.id)) ++j;
        if (j == logN[1]) { sprintf(callText, "seed %d call %08X missing in the copy", seed, a.id); bad = 1; break; }
        used[j] = true; Call &b = logs[1][j];
        if (a.member && !same_value(a.self, b.self, 'P')) { sprintf(callText, "seed %d call %08X object %08X and %08X", seed, a.id, a.self, b.self); bad = 1; }
        for (int k = 0, w = 0; k < a.n && k < b.n && !bad; ++k) {
            char kind = a.spec[0] == '-' ? '-' : a.spec[w];
            if (kind == 'D') { ++k; ++w; u32 x = a.a[k], y = b.a[k]; if (x - y + 4 > 8) { sprintf(callText, "seed %d call %08X argument %d differs", seed, a.id, k); bad = 1; } continue; }
            if (!same_value(a.a[k], b.a[k], kind)) { sprintf(callText, "seed %d call %08X argument %d: %08X and %08X", seed, a.id, k, a.a[k], b.a[k]); bad = 1; }
            if (kind == 'Q') { if (k + 1 < a.n && a.a[k + 1] != b.a[k + 1]) bad = 1; ++k; }
            ++w;
        }
    }
    for (int j = 0; j < logN[1] && !bad && !cut; ++j) if (!used[j]) { sprintf(callText, "seed %d call %08X only in the copy", seed, logs[1][j].id); bad = 1; }
    for (int i = 0; i < globalN && !bad; ++i) { Global &g = globals[i]; u32 b = *(u32 *)g.b;
        if (g.filled && !same_value(g.after, b, 'P')) { sprintf(callText, "seed %d global %08X: %08X and %08X", seed, g.a, g.after, b); bad = 1; } }
    return bad;
}
