// Export every (function, string literal) reference pair.
// Usage: ExportFunctionStrings.java <out.tsv>
// Columns: entry, string_va, kind (ascii|unicode), text (JSON string).
// A row is written for each code reference from inside a function to a
// defined string. Used by tools/python/string_names.py to match functions
// against string literals in lineage bodies. Output goes to the vault.
// @category PreCuDecomp

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

public class ExportFunctionStrings extends GhidraScript {
    @Override
    protected void run() throws Exception {
        int strings = 0, rows = 0;
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0], StandardCharsets.UTF_8)) {
            out.println("entry\tstring_va\tkind\ttext");
            DataIterator it = currentProgram.getListing().getDefinedData(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Data d = it.next();
                if (!d.hasStringValue()) continue;
                StringDataInstance sdi = StringDataInstance.getStringDataInstance(d);
                String v = sdi == null ? null : sdi.getStringValue();
                if (v == null || v.length() < 4) continue;
                strings++;
                String dt = d.getDataType().getName().toLowerCase();
                String kind = (dt.contains("unicode") || dt.contains("wchar") || dt.contains("utf16")) ? "unicode" : "ascii";
                String text = json(v);
                Set<Long> seen = new HashSet<>();
                for (Reference r : getReferencesTo(d.getAddress())) {
                    Address from = r.getFromAddress();
                    Function f = getFunctionContaining(from);
                    if (f == null) continue;
                    long e = f.getEntryPoint().getOffset();
                    if (!seen.add(e)) continue;
                    out.printf("0x%08X\t0x%08X\t%s\t%s%n", e, d.getAddress().getOffset(), kind, text);
                    rows++;
                }
            }
        }
        println("strings=" + strings + " function-string rows=" + rows);
    }

    private static String json(String s) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20 || c > 0x7e) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        return sb.append('"').toString();
    }
}
