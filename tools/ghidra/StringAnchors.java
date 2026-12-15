// Export functions that reference qualified-name strings ("Class::method"),
// as used by profiler blocks, DEBUG_FATAL/WARNING text and report output.
// Usage: StringAnchors.java <out.tsv>
// Columns: string, string_va, function_entry, function_name, refs_from_function
// Output goes to the vault; tools/python/string_anchors.py turns it into
// validation results and naming proposals.
// @category PreCuDecomp

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

public class StringAnchors extends GhidraScript {
    // Class::method, Ns::Class::method, Class::~Class, Class::operator==
    static final Pattern QUALIFIED = Pattern.compile(
        "^[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_~][A-Za-z0-9_]*)+(::operator\\S{1,3})?(\\(\\))?$");

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        int strings = 0, rows = 0;
        try (PrintWriter out = new PrintWriter(args[0], StandardCharsets.UTF_8)) {
            out.println("string\tstring_va\tfunction_entry\tfunction_name\trefs_from_function");
            DataIterator it = currentProgram.getListing().getDefinedData(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Data d = it.next();
                if (!d.hasStringValue()) continue;
                Object v = d.getValue();
                if (!(v instanceof String s)) continue;
                s = s.trim();
                if (s.length() > 120 || !QUALIFIED.matcher(s).matches()) continue;
                strings++;
                Map<Function, Integer> users = new HashMap<>();
                for (Reference r : getReferencesTo(d.getAddress())) {
                    Function f = getFunctionContaining(r.getFromAddress());
                    if (f != null) users.merge(f, 1, Integer::sum);
                }
                for (var e : users.entrySet()) {
                    out.printf("%s\t0x%08X\t0x%08X\t%s\t%d%n", s, d.getAddress().getOffset(),
                        e.getKey().getEntryPoint().getOffset(), e.getKey().getName(true), e.getValue());
                    rows++;
                }
            }
        }
        println("qualified strings=" + strings + " string->function rows=" + rows);
    }
}
