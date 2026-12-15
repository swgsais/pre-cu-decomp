// Export a function inventory of the current program as TSV.
// Usage (headless postScript): ExportFunctionInventory.java <out.tsv>
// Columns: entry, name, namespace, size, convention, thunk, external_callers, callees, source
// Output is vault material (names may come from analysis); the repo commits only
// aggregate counts derived from it.
// @category PreCuDecomp

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.Symbol;

public class ExportFunctionInventory extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("usage: ExportFunctionInventory <out.tsv>");
        }
        int count = 0;
        try (PrintWriter out = new PrintWriter(args[0], StandardCharsets.UTF_8)) {
            out.println("entry\tname\tnamespace\tsize\tconvention\tthunk\tcallers\tcallees\tsource");
            FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
            while (it.hasNext() && !monitor.isCancelled()) {
                Function f = it.next();
                int callers = 0;
                ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(f.getEntryPoint());
                while (refs.hasNext()) {
                    if (refs.next().getReferenceType().isCall()) {
                        callers++;
                    }
                }
                Symbol s = f.getSymbol();
                out.printf("0x%08X\t%s\t%s\t%d\t%s\t%s\t%d\t%d\t%s%n",
                    f.getEntryPoint().getOffset(),
                    f.getName(),
                    f.getParentNamespace().getName(true),
                    f.getBody().getNumAddresses(),
                    f.getCallingConventionName(),
                    f.isThunk(),
                    callers,
                    f.getCalledFunctions(monitor).size(),
                    s.getSource());
                count++;
            }
        }
        println("exported " + count + " functions to " + args[0]);
    }
}
