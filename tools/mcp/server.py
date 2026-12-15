"""MCP server exposing this decomp repository as an RE reference.

Run:   python tools/mcp/server.py          (stdio, JSON-RPC 2.0, no dependencies)
Agent: see .mcp.json at the repository root and AGENTS.md.

Everything is served from committed data, so no binary, Ghidra or vault is
needed. Tools:

  decomp_status        coverage, counts, target identity
  lookup_address       any VA: containing function, name, evidence, vtable
                       references, class objects, imports/exports
  search_symbols       registry names by substring or regex
  get_class            RTTI class: vtables, named slots, bases, derived,
                       lineage definition, layout check, recomp unit
  find_message         client network-message class -> Core3 sources
  bridge_search        Core3/SWGSource concept + combat field + behavior anchors
  list_units           recompilation work queue rows (filter by milestone/area/seed)
  functions_by_hash    functions with a given address-independent code hash
"""

from __future__ import annotations

import bisect
import csv
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROTOCOL = "2025-03-26"


def rows(rel: str) -> list[dict]:
    p = ROOT / rel
    if not p.exists():
        return []
    with p.open(encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def hx(v: str | int) -> int:
    return v if isinstance(v, int) else int(str(v), 16)


class Repo:
    def __init__(self) -> None:
        self.lock = json.loads((ROOT / "config/target.lock.json").read_text(encoding="utf-8"))
        self.status = json.loads((ROOT / "data/status.json").read_text(encoding="utf-8"))
        self.functions = rows("data/target/functions.csv")
        self.fn_starts = [hx(r["va"]) for r in self.functions]
        self.registry = {hx(r["va"]): r for r in rows("symbols/functions.csv")}
        self.classes = {r["class"]: r for r in rows("data/rtti/classes.csv")}
        self.class_by_td = {hx(r["type_descriptor"]): r["class"] for r in self.classes.values()}
        self.vtables = rows("data/rtti/vtables.csv")
        self.vtable_by_va = {hx(v["vtable"]): v for v in self.vtables}
        self.vtables_of = defaultdict(list)
        for v in self.vtables:
            self.vtables_of[v["class"]].append(v)
        self.slots = defaultdict(list)
        self.slot_refs = defaultdict(list)
        for s in rows("data/rtti/vtable_slots.csv"):
            self.slots[s["vtable"]].append(s)
            self.slot_refs[hx(s["target"])].append(s)
        self.bases = defaultdict(list)
        self.derived = defaultdict(list)
        for b in rows("data/rtti/bases.csv"):
            self.bases[b["class"]].append(b)
            if b["order"] == "1":
                self.derived[b["base"]].append(b["class"])
        self.crosswalk = {r["class"]: r for r in rows("data/crosswalk/class_source.csv")}
        self.layout = {r["class"]: r for r in rows("data/crosswalk/vtable_layout_check.csv")}
        self.units = rows("data/recomp/units.csv")
        self.unit_of = {}
        for u in self.units:
            for c in u["classes"].split(";"):
                if c:
                    self.unit_of[c] = u["unit"]
        self.exports = {hx(r["va"]): r for r in rows("data/target/exports.csv")}
        self.imports = {hx(r["iat_va"]): r for r in rows("data/target/imports.csv")}
        self.messages = {r["class"]: r for r in rows("data/bridge/client_messages_core3.csv")}
        self.anchors = rows("data/bridge/client_behavior_anchors.csv")
        self.concepts = rows("docs/bridge/core3-to-swgsource-concepts.csv")
        self.fields = rows("docs/bridge/core3-combat-field-map.csv")
        self.by_hash = defaultdict(list)
        for r in self.functions:
            if r["code_hash"]:
                self.by_hash[r["code_hash"]].append(r["va"])

    # -- helpers -------------------------------------------------------------
    def containing(self, va: int) -> dict | None:
        i = bisect.bisect_right(self.fn_starts, va) - 1
        if i < 0:
            return None
        f = self.functions[i]
        return f if va < hx(f["va"]) + int(f["size"]) else None

    def name(self, va: int) -> str:
        r = self.registry.get(va)
        return r["name"] if r else ""

    def section(self, va: int) -> str:
        for s in json.loads((ROOT / "data/target/pe.json").read_text(encoding="utf-8"))["sections"]:
            lo = hx(s["va"])
            if lo <= va < lo + int(s["vsize"], 16):
                return s["name"]
        return ""

    # -- tools -----------------------------------------------------------------
    def decomp_status(self) -> dict:
        return {"target": {k: self.lock[k] for k in ("version", "sha256", "buildIdString", "imageBase", "entryPoint")},
                "functionsInTable": len(self.functions), "namedFunctions": len(self.registry),
                "classes": len(self.classes), "vtables": len(self.vtables), "status": self.status}

    def lookup_address(self, address: str) -> dict:
        va = hx(address)
        out: dict = {"va": f"0x{va:08X}", "section": self.section(va)}
        f = self.containing(va)
        if f:
            entry = hx(f["va"])
            out["function"] = {**f, "offset": va - entry, "name": self.name(entry),
                               "registry": self.registry.get(entry)}
        if va in self.slot_refs:
            out["vtableSlotReferences"] = self.slot_refs[va][:25]
        if va in self.vtable_by_va:
            out["vtable"] = self.vtable_by_va[va]
        if va in self.class_by_td:
            out["typeDescriptorOf"] = self.class_by_td[va]
        if va in self.exports:
            out["export"] = self.exports[va]
        if va in self.imports:
            out["import"] = self.imports[va]
        if va == hx(self.lock["buildIdStringVa"]):
            out["note"] = f"build id string {self.lock['buildIdString']}"
        return out

    def search_symbols(self, query: str, regex: bool = False, limit: int = 50) -> dict:
        rx = re.compile(query, re.I) if regex else None
        q = query.lower()
        hits = [r for r in self.registry.values() if (rx.search(r["name"]) if rx else q in r["name"].lower())]
        hits.sort(key=lambda r: r["name"])
        return {"total": len(hits), "results": hits[: max(1, min(limit, 500))]}

    def get_class(self, name: str, include_slots: bool = True) -> dict:
        if name not in self.classes:
            cands = [c for c in self.classes if c.lower().endswith(name.lower())][:20]
            return {"error": f"class {name!r} not found", "candidates": cands}
        vts = []
        for v in self.vtables_of[name]:
            entry = dict(v)
            if include_slots:
                entry["slots"] = [{"slot": int(s["slot"]), "target": s["target"], "name": self.name(hx(s["target"]))}
                                  for s in self.slots[v["vtable"]]]
            vts.append(entry)
        own = [r for r in self.registry.values() if r["name"].startswith(name + "::")]
        return {"class": self.classes[name], "lineage": self.crosswalk.get(name),
                "layoutCheck": self.layout.get(name), "recompUnit": self.unit_of.get(name),
                "bases": self.bases.get(name, []), "derived": sorted(self.derived.get(name, [])),
                "vtables": vts, "namedMembers": sorted(own, key=lambda r: r["va"])[:200]}

    def find_message(self, name: str) -> dict:
        if name in self.messages:
            return self.messages[name]
        q = name.lower()
        return {"matches": [m for k, m in self.messages.items() if q in k.lower()][:50]}

    def bridge_search(self, term: str, limit: int = 40) -> dict:
        q = term.lower()

        def hit(r: dict) -> bool:
            return any(q in str(v).lower() for v in r.values())
        return {"behaviorAnchors": [r for r in self.anchors if hit(r)][:limit],
                "core3ToSwgsource": [r for r in self.concepts if hit(r)][:limit],
                "combatFieldMap": [r for r in self.fields if hit(r)][:limit],
                "messages": [r for r in self.messages.values() if hit(r)][:limit]}

    def list_units(self, milestone: str = "", area: str = "", seed: str = "", limit: int = 50) -> dict:
        res = [u for u in self.units if (not milestone or u["milestone"] == milestone)
               and (not area or area.lower() in u["area"].lower()) and (not seed or u["seed"] == seed)]
        return {"total": len(res), "results": res[: max(1, min(limit, 500))]}

    def functions_by_hash(self, code_hash: str) -> dict:
        vas = self.by_hash.get(code_hash.lower(), [])
        return {"count": len(vas), "functions": [{"va": v, "name": self.name(hx(v))} for v in vas[:100]]}


TOOLS = {
    "decomp_status": ("Target identity, function/class counts and naming/reconstruction coverage.", {}, []),
    "lookup_address": ("Resolve any virtual address in the locked target: containing function and offset, "
                       "registry name/evidence/confidence, vtable slots pointing at it, vtable/type-descriptor "
                       "identity, import/export.", {"address": {"type": "string", "description": "hex VA, e.g. 0x00F503A0"}},
                       ["address"]),
    "search_symbols": ("Search named functions in the registry by substring (default) or regex.",
                       {"query": {"type": "string"}, "regex": {"type": "boolean"}, "limit": {"type": "integer"}},
                       ["query"]),
    "get_class": ("RTTI class details: vtables with per-slot targets and names, bases, derived classes, "
                  "lineage definition, layout check, recomp unit, named members.",
                  {"name": {"type": "string", "description": "qualified class name, e.g. SwgCuiCombatQueue"},
                   "include_slots": {"type": "boolean"}}, ["name"]),
    "find_message": ("Client network-message class joined to SWGEmu Core3 sources at the pinned commit.",
                     {"name": {"type": "string"}}, ["name"]),
    "bridge_search": ("Search behavior anchors, Core3-to-SWGSource concepts, combat field map and message bridge.",
                      {"term": {"type": "string"}, "limit": {"type": "integer"}}, ["term"]),
    "list_units": ("Recompilation work queue (translation units) filtered by milestone (D3-D7), area, seed "
                   "(lineage|none|partial).",
                   {"milestone": {"type": "string"}, "area": {"type": "string"}, "seed": {"type": "string"},
                    "limit": {"type": "integer"}}, []),
    "functions_by_hash": ("Functions whose address-independent code hash equals the given hash "
                          "(for matching against other client builds).",
                          {"code_hash": {"type": "string"}}, ["code_hash"]),
}


def tool_list() -> list[dict]:
    return [{"name": n, "description": d, "inputSchema": {"type": "object", "properties": p, "required": r}}
            for n, (d, p, r) in TOOLS.items()]


def main() -> int:
    repo: Repo | None = None
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        mid, method = msg.get("id"), msg.get("method")
        if mid is None:  # notification
            continue
        try:
            if method == "initialize":
                ver = (msg.get("params") or {}).get("protocolVersion", PROTOCOL)
                lock = json.loads((ROOT / "config/target.lock.json").read_text(encoding="utf-8"))
                result = {"protocolVersion": ver, "capabilities": {"tools": {}},
                          "serverInfo": {"name": f"swgclient-decomp-{lock['version']}", "version": "1"},
                          "instructions": f"Reference data for SwgClient_r {lock['version']} "
                                          f"(SHA-256 {lock['sha256'][:12]}...). Addresses are valid only for "
                                          "that binary (see decomp_status). Names carry evidence and "
                                          "confidence; tentative names need confirmation before use."}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": tool_list()}
            elif method == "tools/call":
                p = msg.get("params") or {}
                name, args = p.get("name"), p.get("arguments") or {}
                if name not in TOOLS:
                    raise ValueError(f"unknown tool {name}")
                repo = repo or Repo()
                data = getattr(repo, name)(**args)
                result = {"content": [{"type": "text", "text": json.dumps(data, indent=1)}],
                          "isError": isinstance(data, dict) and "error" in data}
            else:
                raise LookupError(f"method not found: {method}")
            reply = {"jsonrpc": "2.0", "id": mid, "result": result}
        except LookupError as e:
            reply = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": str(e)}}
        except Exception as e:  # tool failure is reported, never crashes the server
            reply = {"jsonrpc": "2.0", "id": mid,
                     "result": {"content": [{"type": "text", "text": f"error: {e}"}], "isError": True}}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
