// Apply committed repo symbols to the Ghidra program.
// Usage: ApplyRepoSymbols.java <repo-root>
// Reads:
//   symbols/functions.csv  va,name,status,... (rows with status 'unmapped' are skipped)
//   data/rtti/vtables.csv  class,...,vtable,subobject_offset,...
// Functions are created when missing; names are applied as IMPORTED so analyst
// edits (USER_DEFINED) always win and are never overwritten.
// @category PreCuDecomp

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.NamespaceUtils;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Namespace;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class ApplyRepoSymbols extends GhidraScript {

    static List<String> parseCsvLine(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean q = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (q) {
                if (c == '"' && i + 1 < line.length() && line.charAt(i + 1) == '"') { cur.append('"'); i++; }
                else if (c == '"') q = false;
                else cur.append(c);
            } else if (c == '"') q = true;
            else if (c == ',') { out.add(cur.toString()); cur.setLength(0); }
            else cur.append(c);
        }
        out.add(cur.toString());
        return out;
    }

    static List<Map<String, String>> readCsv(File f) throws Exception {
        List<Map<String, String>> rows = new ArrayList<>();
        if (!f.exists()) return rows;
        List<String> lines = Files.readAllLines(f.toPath(), StandardCharsets.UTF_8);
        if (lines.isEmpty()) return rows;
        List<String> head = parseCsvLine(lines.get(0));
        for (int i = 1; i < lines.size(); i++) {
            if (lines.get(i).isBlank()) continue;
            List<String> v = parseCsvLine(lines.get(i));
            Map<String, String> m = new HashMap<>();
            for (int j = 0; j < head.size() && j < v.size(); j++) m.put(head.get(j), v.get(j));
            rows.add(m);
        }
        return rows;
    }

    /** Index of the "::" separating namespace and leaf, ignoring template args and operator text. */
    static int splitPoint(String q) {
        int limit = q.indexOf("operator");
        if (limit < 0) limit = q.length();
        int depth = 0, split = -1;
        for (int i = 0; i + 1 < limit; i++) {
            char c = q.charAt(i);
            if (c == '<') depth++;
            else if (c == '>') depth--;
            else if (depth == 0 && c == ':' && q.charAt(i + 1) == ':') { split = i; i++; }
        }
        return split;
    }

    Namespace namespaceFor(String qualified) throws Exception {
        int s = splitPoint(qualified);
        if (s < 0 || qualified.substring(0, s).contains("<")) return currentProgram.getGlobalNamespace();
        return NamespaceUtils.createNamespaceHierarchy(qualified.substring(0, s), null, currentProgram,
            SourceType.IMPORTED);
    }

    static String leaf(String qualified) {
        int s = splitPoint(qualified);
        String l = (s < 0 || qualified.substring(0, s).contains("<")) ? qualified : qualified.substring(s + 2);
        return l.replace(' ', '_');
    }

    boolean applyLabel(Address a, String qualified, boolean isFunction) throws Exception {
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol primary = st.getPrimarySymbol(a);
        if (primary != null && primary.getSource() == SourceType.USER_DEFINED) return false;
        Namespace ns = namespaceFor(qualified);
        String name = leaf(qualified);
        if (isFunction) {
            Function f = getFunctionAt(a);
            if (f == null) {
                new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
                f = getFunctionAt(a);
            }
            if (f == null) { println("could not create function at " + a); return false; }
            f.setParentNamespace(ns);
            f.setName(name, SourceType.IMPORTED);
        } else {
            st.createLabel(a, name, ns, SourceType.IMPORTED).setPrimary();
        }
        return true;
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) throw new IllegalArgumentException("usage: ApplyRepoSymbols <repo-root>");
        File root = new File(args[0]);
        int fn = 0, vt = 0, skipped = 0, failed = 0;

        List<Map<String, String>> registry = readCsv(new File(root, "symbols/functions.csv"));
        // Reset IMPORTED function names that the registry no longer carries, so a
        // withdrawn name never lingers in the database. USER_DEFINED names stay.
        java.util.Set<Long> wanted = new java.util.HashSet<>();
        for (Map<String, String> r : registry) {
            if (!r.getOrDefault("name", "").isEmpty() && !"unmapped".equals(r.get("status"))) {
                wanted.add(Long.decode(r.get("va")));
            }
        }
        int reset = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (f.getSymbol().getSource() == SourceType.IMPORTED && !wanted.contains(f.getEntryPoint().getOffset())) {
                f.setParentNamespace(currentProgram.getGlobalNamespace());
                f.setName(null, SourceType.DEFAULT);
                reset++;
            }
        }
        println("reset stale imported names=" + reset);

        for (Map<String, String> r : registry) {
            String status = r.getOrDefault("status", "");
            String name = r.getOrDefault("name", "");
            if (name.isEmpty() || status.equals("unmapped")) { skipped++; continue; }
            try {
                if (applyLabel(toAddr(Long.decode(r.get("va"))), name, true)) fn++; else skipped++;
            } catch (Exception ex) {
                println("bad symbol " + r.get("va") + " " + name + ": " + ex.getMessage());
                failed++;
            }
        }
        for (Map<String, String> r : readCsv(new File(root, "data/rtti/vtables.csv"))) {
            String cls = r.get("class");
            String off = r.getOrDefault("subobject_offset", "0");
            String label = cls + "::vftable" + (off.equals("0") ? "" : "_at_" + off);
            if (applyLabel(toAddr(Long.decode(r.get("vtable"))), label, false)) vt++;
        }
        println("applied functions=" + fn + " vtables=" + vt + " skipped=" + skipped + " failed=" + failed);
    }
}
