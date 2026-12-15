// Export each function's ordered list of direct call targets.
// Usage: ExportCallGraph.java <out.tsv>
// Columns: entry, callees (space-separated hex entry points, in instruction
// order, duplicates kept). Indirect calls (vtable, function pointer) are
// omitted; calls into thunks resolve to the thunked function.
// Used by tools/python/compare_clients.py --calls-a/--calls-b to propagate
// cross-build function pairs. Output goes to the vault.
// @category PreCuDecomp

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class ExportCallGraph extends GhidraScript {
    @Override
    protected void run() throws Exception {
        int n = 0;
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0], StandardCharsets.UTF_8)) {
            out.println("entry\tcallees");
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (monitor.isCancelled()) break;
                String nm = f.getName();
                if (nm.startsWith("Unwind@") || nm.startsWith("Catch") || f.isThunk()) continue;
                StringBuilder sb = new StringBuilder();
                for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                    if (!ins.getFlowType().isCall()) continue;
                    Address[] flows = ins.getFlows();
                    if (flows.length != 1) continue;
                    Function callee = getFunctionAt(flows[0]);
                    if (callee == null) continue;
                    if (callee.isThunk() && callee.getThunkedFunction(true) != null) callee = callee.getThunkedFunction(true);
                    if (sb.length() > 0) sb.append(' ');
                    sb.append(String.format("%08X", callee.getEntryPoint().getOffset()));
                }
                out.printf("0x%08X\t%s%n", f.getEntryPoint().getOffset(), sb);
                n++;
            }
        }
        println("call graph rows=" + n);
    }
}
