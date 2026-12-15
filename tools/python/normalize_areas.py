"""P0.3: normalize the registry's `area` labels to canonical library names.

Canonical names are the lineage library directory names
(`engine/client/library/<name>`, `engine/shared/library/<name>`,
`game/client/library/<name>`, `game/shared/library/<name>`,
`external/ours/library/<name>`, `external/3rd/library/<name>`).

Two rules, applied in order:
  1. LABEL_MAP remaps the 85 non-empty legacy labels to canonical names.
  2. Rows with an empty area but a unit get their area from the unit path
     (the path segment after `library/`).

Rows that are still empty afterwards (named functions without a unit) are
left for P1's unit-assignment pass.

Usage:
  python tools/python/normalize_areas.py [--check]
"""

from __future__ import annotations

import csv
import sys
from collections import Counter

from pcu_pe import REPO_ROOT

REG = REPO_ROOT / "symbols" / "functions.csv"
FIELDS = ["va", "name", "status", "area", "unit", "lineage", "evidence", "confidence"]

# Legacy label -> canonical lineage library name.
LABEL_MAP = {
    # client engine libraries (engine/client/library)
    "clientgame": "clientGame",
    "clientAnimation": "clientAnimation",
    "clientanimation": "clientAnimation",
    "clientAudio": "clientAudio",
    "clientaudio": "clientAudio",
    "audio": "clientAudio",
    "clientbugreporting": "clientBugReporting",
    "clientDirectInput": "clientDirectInput",
    "clientdirectinput": "clientDirectInput",
    "clientGraphics": "clientGraphics",
    "clientgraphics": "clientGraphics",
    "graphics": "clientGraphics",
    "clientObject": "clientObject",
    "clientobject": "clientObject",
    "object": "clientObject",  # GameCamera, DetailAppearanceTemplate (2005)
    "clientParticle": "clientParticle",
    "clientparticle": "clientParticle",
    "particle": "clientParticle",
    "clientSkeletalAnimation": "clientSkeletalAnimation",
    "clientskeletalanimation": "clientSkeletalAnimation",
    "clientTerrain": "clientTerrain",
    "clientterrain": "clientTerrain",
    "clientTextureRenderer": "clientTextureRenderer",
    "clienttexturerenderer": "clientTextureRenderer",
    "clientUserInterface": "clientUserInterface",
    "clientuserinterface": "clientUserInterface",
    "user_interface": "clientUserInterface",  # pc_user_interface_cui_*_2005
    "UiBuilder": "clientUserInterface",  # CuiLayer
    # shared engine libraries (engine/shared/library)
    "sharedFoundation": "sharedFoundation",
    "sharedfoundation": "sharedFoundation",
    "foundation": "sharedFoundation",  # MemoryBlockManager operator new/delete
    "sharedFile": "sharedFile",
    "sharedfile": "sharedFile",
    "sharedMath": "sharedMath",
    "sharedmath": "sharedMath",
    "sharedNetworkMessages": "sharedNetworkMessages",
    "sharednetworkmessages": "sharedNetworkMessages",
    "sharedMessageDispatch": "sharedMessageDispatch",
    "sharedmessagedispatch": "sharedMessageDispatch",
    "messagedispatch": "sharedMessageDispatch",  # Transceiver et al.
    "sharedGame": "sharedGame",
    "sharedgame": "sharedGame",
    "sharedObject": "sharedObject",
    "sharedobject": "sharedObject",
    "sharedUtility": "sharedUtility",
    "sharedutility": "sharedUtility",
    "utility": "sharedUtility",  # pc_utility_location_2005
    "sharedTerrain": "sharedTerrain",
    "sharedterrain": "sharedTerrain",
    "sharedCollision": "sharedCollision",
    "sharedcollision": "sharedCollision",
    "collision": "sharedCollision",  # CollisionWorld (2005)
    "sharedNetwork": "sharedNetwork",
    "sharednetwork": "sharedNetwork",
    "sharedSkillSystem": "sharedSkillSystem",
    "sharedskillsystem": "sharedSkillSystem",
    "skill_system": "sharedSkillSystem",  # SkillManager/SkillObject (2005)
    "sharedLog": "sharedLog",
    "sharedlog": "sharedLog",
    "sharedImage": "sharedImage",
    "sharedIoWin": "sharedIoWin",
    "sharedPathfinding": "sharedPathfinding",
    "sharedRemoteDebugServer": "sharedRemoteDebugServer",
    "sharedSwitcher": "sharedSwitcher",
    "sharedDebug": "sharedDebug",
    "shareddebug": "sharedDebug",
    "sharedCommandParser": "sharedCommandParser",
    "sharedCompression": "sharedCompression",
    # game libraries
    "swgClientUserInterface": "swgClientUserInterface",
    "swgclientuserinterface": "swgClientUserInterface",
    "swg_client_user_interface": "swgClientUserInterface",
    "swgSharedNetworkMessages": "swgSharedNetworkMessages",
    "swgsharedutility": "swgSharedUtility",
    # external libraries (kept as their own canonical names)
    "ui": "ui",  # legacy UI toolkit, external/3rd/library/ui
    "archive": "archive",
    "fileInterface": "fileInterface",
    "localization": "localization",
    # runtime / triage buckets (kept, already canonical)
    "stl": "stl",
    "stlport453": "stl",  # pc_stlport453_*_2005 -> STLport
    "crt": "crt",
    "misc": "misc",
    "unk": "unk",
    # resolved by unit path (rule 2)
    "binonly": "",
    # 2005-era provisional names, resolved by class location in the lineage
    "game": "clientGame",  # QuestJournalManager
}


def area_from_unit(unit: str) -> str:
    parts = unit.split("library/")
    if len(parts) != 2:
        return ""
    return parts[1].split("/", 1)[0]


def main(check_only: bool) -> int:
    with open(REG, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    before = Counter(r["area"] for r in rows)
    moved: Counter = Counter()
    filled = 0
    for r in rows:
        old = r["area"]
        new = LABEL_MAP.get(old, old)
        if new == "" and r["unit"]:
            new = area_from_unit(r["unit"])
        if new == "" and old:
            # label mapped to '' but no unit to derive from
            new = old
        if new != old:
            moved[f"{old!r} -> {new!r}"] += 1
            r["area"] = new
        if old == "" and new:
            filled += 1
    after = Counter(r["area"] for r in rows)
    print(f"rows: {len(rows)}; labels before: {len(before)}, after: {len(after)}")
    print(f"rows changed: {sum(moved.values())} (of which {filled} empty->derived-from-unit)")
    for k, n in sorted(moved.items()):
        print(f"  {n:6d}  {k}")
    print("\nfinal areas:")
    for a, n in after.most_common():
        print(f"  {n:7d}  {a!r}")
    if check_only:
        return 0
    with open(REG, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
    print(f"\nwrote {REG}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main("--check" in sys.argv[1:]))
