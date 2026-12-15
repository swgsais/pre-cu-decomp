// Diagnose a function the decompiler rejects: retry under each simplification
// style and option set, and dump its disassembly with flow facts.
// Usage: DiagnoseDecompile.java <hex VA> <out-dir>
// Writes <out-dir>/<VA>.diag.txt, <VA>.asm and any <VA>.<style>.c that succeeds.
// Output goes to the vault.
// @category PreCuDecomp

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class DiagnoseDecompile extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        Address a = toAddr(Long.decode(args[0].startsWith("0x") ? args[0] : "0x" + args[0]));
        File dir = new File(args[1]);
        dir.mkdirs();
        Function f = getFunctionAt(a);
        if (f == null) throw new IllegalArgumentException("no function at " + a);
        String base = String.format("%08X", a.getOffset());
        try (PrintWriter d = new PrintWriter(new File(dir, base + ".diag.txt"), StandardCharsets.UTF_8);
             PrintWriter asm = new PrintWriter(new File(dir, base + ".asm"), StandardCharsets.UTF_8)) {
            d.printf("function %s at %s, convention %s, signature %s%n", f.getName(true), a,
                f.getCallingConventionName(), f.getSignature());
            d.printf("body ranges: %d, bytes: %d, stack purge: %d, noreturn: %b%n",
                f.getBody().getNumAddressRanges(), f.getBody().getNumAddresses(), f.getStackPurgeSize(), f.hasNoReturn());
            for (AddressRange r : f.getBody()) d.printf("  range %s - %s%n", r.getMinAddress(), r.getMaxAddress());
            for (Reference r : getReferencesTo(a)) d.printf("  ref from %s (%s) in %s%n", r.getFromAddress(),
                r.getReferenceType(), getFunctionContaining(r.getFromAddress()));
            for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                StringBuilder sb = new StringBuilder();
                sb.append(String.format("%s  %-40s", ins.getAddress(), ins.toString()));
                if (ins.getFlowType().isCall() || ins.getFlowType().isJump()) {
                    for (Address t : ins.getFlows()) {
                        Function tf = getFunctionContaining(t);
                        sb.append(" -> ").append(t);
                        if (tf != null) {
                            sb.append(' ').append(tf.getName()).append(" purge=").append(tf.getStackPurgeSize())
                              .append(tf.hasNoReturn() ? " NORETURN" : "").append(' ').append(tf.getCallingConventionName());
                            if (ins.getFlowType().isJump() && !tf.equals(f)) sb.append(" [JUMP OUT OF FUNCTION]");
                        }
                    }
                    if (ins.getFlows().length == 0) sb.append(" (computed)");
                }
                asm.println(sb);
            }
            String[] styles = {"decompile", "normalize", "register", "firstpass", "paramid"};
            for (String style : styles) {
                for (int variant = 0; variant < 2; variant++) {
                    DecompInterface ifc = new DecompInterface();
                    DecompileOptions o = new DecompileOptions();
                    if (variant == 1) o.setEliminateUnreachable(false);
                    ifc.setOptions(o);
                    ifc.toggleCCode(true);
                    ifc.toggleSyntaxTree(false);
                    ifc.setSimplificationStyle(style);
                    ifc.openProgram(currentProgram);
                    DecompileResults r = ifc.decompileFunction(f, 300, monitor);
                    boolean ok = r != null && r.decompileCompleted() && r.getDecompiledFunction() != null;
                    String tag = style + (variant == 1 ? "+keep-unreachable" : "");
                    d.printf("style %-28s %s%n", tag, ok ? "OK" : "FAILED: " + (r == null ? "null" : r.getErrorMessage().trim()));
                    if (ok) {
                        try (PrintWriter w = new PrintWriter(new File(dir, base + "." + tag + ".c"), StandardCharsets.UTF_8)) {
                            w.print(r.getDecompiledFunction().getC());
                        }
                    }
                    ifc.dispose();
                }
            }
        }
        println("diagnosis written for " + a);
    }
}
