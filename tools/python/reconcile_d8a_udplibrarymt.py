"""One-shot reconciliation edits for the D8a UdpLibraryMT chunk (2026-12-05).

Changes:
  1. Promote the 8 clean UdpLibraryMT.cpp functions (lineage UdpLibraryMT.cpp,
     excluding the misattributed 0x00B8D7C0) to reconstructed.
  2. Fix 0x00B8D7C0: it is NOT UdpLibraryMT::startNetworkThread (that static is
     inlined into install). Its body is new-FuncPtrThreadZero + TypedThreadHandle
     ctor (impl=, ref(), start()) == the out-of-line runThread from RunThread.cpp.
     Rename startNetworkThread -> runThread, reattribute to the RunThread.cpp
     unit (sharedThread), mark reconstructed.
  3. Fix 0x00B8D390: it is NOT runThread. Its body sets Thread::vftable +
     refcount(1) + name(new std::string) and is called only from runThread ==
     the Thread() default base ctor from win32/Thread.cpp. Rename runThread ->
     Thread::Thread, reattribute to the Thread.cpp unit, mark reconstructed.
     (0x00B8D450 is the named ctor Thread::Thread(const std::string&); the two
     are overloads and share the name, which symbols.py check notes, not errors.)
  4. Add 0x012BC470 networkThreadFunc: a real function in the binary (install
     passes its address to runThread) that Ghidra's function table missed
     (function-pointer-only reachability). Body matches the lineage exactly.
     Part of the UdpLibraryMT.cpp unit.

Run from the repo root with the vault venv python.
"""

from __future__ import annotations

import sys

sys.path.insert(0, "tools/python")
import symbols as registry

TAG = "reconstructed:2026-12-05;syntax:g++-m32"
UDP_UNIT = "src/engine/shared/library/sharedNetwork/src/shared/UdpLibraryMT/UdpLibraryMT.cpp"
UDP_LIN = "engine/shared/library/sharedNetwork/src/shared/UdpLibraryMT/UdpLibraryMT.cpp"
RUN_UNIT = "src/engine/shared/library/sharedThread/src/shared/RunThread.cpp"
RUN_LIN = "engine/shared/library/sharedThread/src/shared/RunThread.cpp"
THR_UNIT = "src/engine/shared/library/sharedThread/src/win32/Thread.cpp"
THR_LIN = "engine/shared/library/sharedThread/src/win32/Thread.cpp"


def main() -> int:
    rows = registry.load()

    # 2. 0x00B8D7C0 -> runThread (RunThread.cpp)
    r = rows.get("0x00B8D7C0")
    if r is None:
        print("ERROR: 0x00B8D7C0 missing"); return 1
    assert r["name"] == "startNetworkThread", f"unexpected name {r['name']}"
    r["name"] = "runThread"
    r["status"] = "reconstructed"
    r["area"] = "sharedThread"
    r["unit"] = RUN_UNIT
    r["lineage"] = RUN_LIN + ":31"
    r["evidence"] = f"body-review;correction:wrong-function;was:startNetworkThread;{TAG}"
    r["confidence"] = "strong"
    print("0x00B8D7C0 startNetworkThread -> runThread (RunThread.cpp, reconstructed)")

    # 3. 0x00B8D390 -> Thread::Thread (win32/Thread.cpp)
    r = rows.get("0x00B8D390")
    if r is None:
        print("ERROR: 0x00B8D390 missing"); return 1
    assert r["name"] == "runThread", f"unexpected name {r['name']}"
    r["name"] = "Thread::Thread"
    r["status"] = "reconstructed"
    r["area"] = "sharedThread"
    r["unit"] = THR_UNIT
    r["lineage"] = THR_LIN + ":78"
    r["evidence"] = f"body-review;correction:wrong-function;was:runThread;{TAG}"
    r["confidence"] = "strong"
    print("0x00B8D390 runThread -> Thread::Thread (Thread.cpp, reconstructed)")

    # 4. add 0x012BC470 networkThreadFunc (UdpLibraryMT.cpp)
    if "0x012BC470" in rows:
        print("0x012BC470 already present; skipping add")
    else:
        rows["0x012BC470"] = {
            "va": "0x012BC470",
            "name": "networkThreadFunc",
            "status": "reconstructed",
            "area": "sharedNetwork",
            "unit": UDP_UNIT,
            "lineage": UDP_LIN + ":45",
            "evidence": f"body-review;{TAG};ghidra-missed:function-pointer-only",
            "confidence": "strong",
        }
        print("added 0x012BC470 networkThreadFunc (UdpLibraryMT.cpp, reconstructed)")

    # 1. promote the 8 clean UdpLibraryMT.cpp functions
    promoted = 0
    for va, r in rows.items():
        if va in ("0x00B8D7C0", "0x012BC470"):
            continue
        lin = r.get("lineage", "").split(":", 1)[0]
        if lin != UDP_LIN:
            continue
        if r["status"] == "reconstructed":
            continue
        r["status"] = "reconstructed"
        r["area"] = "sharedNetwork"
        r["unit"] = UDP_UNIT
        ev = r.get("evidence", "")
        if TAG not in ev:
            r["evidence"] = (ev + ";" + TAG) if ev else TAG
        promoted += 1
        print(f"promoted {va} {r['name']}")
    print(f"promoted {promoted} clean UdpLibraryMT functions")

    registry.save(rows)
    print("saved")
    return 0


if __name__ == "__main__":
    sys.exit(main())