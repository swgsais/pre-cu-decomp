"""Bridge client network-message classes to SWGEmu Core3 sources.

Usage:
  python tools/python/core3_bridge.py <core3-tree.json> [--sibling <other-decomp-repo>]

  <core3-tree.json>  GitHub tree listing of swgemu/Core3 at the pinned commit
                     (config/core3.lock.json), e.g.
                     gh api "repos/swgemu/Core3/git/trees/<commit>?recursive=1" > core3-tree.json
  --sibling          optional root of the sibling decomp (the other client build),
                     to mark which messages exist in both builds

Joins every RTTI class that is a network message (lineage area
sharedNetworkMessages / swgSharedNetworkMessages, or named *Message,
MessageQueue*, *Msg) to Core3 files whose file stem equals the class name.
A match means "Core3 implements a server-side codec with this name", which is
where wire layouts and server behavior are cross-checked. It is a navigation
join, not proof of identical layout.

Writes data/bridge/client_messages_core3.csv and data/bridge/summary.json.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from pathlib import Path
from collections import Counter, defaultdict

from pcu_pe import REPO_ROOT, load_lock

MESSAGE_AREAS = ("sharedNetworkMessages", "swgSharedNetworkMessages", "clientNetwork")
MESSAGE_NAME = re.compile(r"(Message|Msg)$|^MessageQueue")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("core3_tree")
    ap.add_argument("--sibling", help="sibling decomp repo root (other client build)")
    ap.add_argument("--cu-classes", help=argparse.SUPPRESS)  # legacy: CU classes.csv path
    a = ap.parse_args()
    lock = json.loads((REPO_ROOT / "config/core3.lock.json").read_text(encoding="utf-8"))
    tree = json.loads(open(a.core3_tree, encoding="utf-8").read())
    if tree.get("sha") and tree["sha"] != lock["commit"]:
        raise SystemExit(f"tree is for {tree['sha']}, lock pins {lock['commit']}")

    by_stem: dict[str, list[str]] = defaultdict(list)
    for e in tree["tree"]:
        p = e["path"]
        if e["type"] != "blob" or not p.startswith("MMOCoreORB/src/") or not p.endswith((".h", ".cpp", ".idl")):
            continue
        by_stem[p.rsplit("/", 1)[-1].rsplit(".", 1)[0]].append(p)

    cu = set()
    sib_col = "in_sibling"
    if a.sibling:
        sib = Path(a.sibling)
        cu = {r["class"] for r in csv.DictReader(open(sib / "data/rtti/classes.csv", encoding="utf-8"))}
        ver = json.loads((sib / "config/target.lock.json").read_text(encoding="utf-8"))["version"]
        sib_col = "in_" + ver.replace(".", "_")
    elif a.cu_classes:
        cu = {r["class"] for r in csv.DictReader(open(a.cu_classes, encoding="utf-8"))}
        sib_col = "in_0_0_140_646"

    classes = {r["class"]: r for r in csv.DictReader(open(REPO_ROOT / "data/rtti/classes.csv", encoding="utf-8"))}
    xw = {r["class"]: r for r in csv.DictReader(open(REPO_ROOT / "data/crosswalk/class_source.csv", encoding="utf-8"))}
    rows, stats = [], Counter()
    for qn, c in sorted(classes.items()):
        if "<" in qn or "::" in qn:
            continue
        x = xw.get(qn, {})
        area = x.get("area", "").rsplit("/", 1)[-1]
        if area not in MESSAGE_AREAS and not MESSAGE_NAME.search(qn):
            continue
        hits = sorted(by_stem.get(qn, []))
        state = "core3-match" if hits else "client-only-name"
        stats[state] += 1
        if cu:
            stats["in-sibling" if qn in cu else "absent-in-sibling"] += 1
        rows.append({
            "class": qn,
            "client_area": area,
            "lineage_status": x.get("status", ""),
            "lineage_definition": x.get("definition", ""),
            "type_descriptor": c["type_descriptor"],
            "primary_vtable": c["primary_vtable"],
            "core3": state,
            "core3_paths": ";".join(hits[:4]),
            sib_col: ("yes" if qn in cu else "no") if cu else "",
        })

    out = REPO_ROOT / "data/bridge"
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "client_messages_core3.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]), lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    summary = {"schemaVersion": 1, "client": load_lock()["version"],
               "core3": {"repository": lock["repository"], "commit": lock["commit"]},
               "messageClasses": len(rows), "join": dict(stats)}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
