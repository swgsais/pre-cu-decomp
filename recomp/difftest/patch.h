// Values the coverage search (cover.h) puts in the place of what a filling would give. Both sides see the same ones.
struct Patch { u32 kind, at, size, value; };            // 0 test memory, 1 argument, 2 answer of a stand-in (at = function, size = how many before it), 3 global, 4 page made on demand
static Patch patches[12]; static int patchN;
static u32 lastCall, lastNth;                           // the stand-in that answered last
static bool patched(u32 kind, u32 at, u32 size, u32 &v) {
    for (int i = patchN; i-- > 0;) if (patches[i].kind == kind && patches[i].at == at && (kind != 2 || patches[i].size == size)) { v = patches[i].value; return true; }
    return false;
}
static void patch_bytes(u32 kind, void *memory, u32 from, u32 bytes) {
    for (int i = 0; i < patchN; ++i) if (patches[i].kind == kind && patches[i].at >= from && patches[i].at + patches[i].size <= from + bytes)
        memcpy((char *)memory + (patches[i].at - from), &patches[i].value, min(patches[i].size, 4u));
}
// an object of which every word is zero: lists and trees end in it
static const u32 QUIET = 0xF000;
static void quiet_block() {
    for (int i = 0; i < patchN; ++i) if (patches[i].value - (u32)arena - QUIET < 0xE00) { memset((char *)fresh + QUIET, 0, 0xE80); return; }
}
