// Experiment: give listed callees a `float` return type, then decompile one function.
// Usage: RetypeAndDecompile.java <function VA> <out.c> [<callee VA> | sig=<convention>:<type>,...]...
// Run with -readOnly to test a hypothesis without changing the database; run
// without it to keep the corrected signatures. Output goes to the vault.
// @category PreCuDecomp

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.FloatDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

public class RetypeAndDecompile extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        Function f = getFunctionAt(toAddr(Long.decode(args[0])));
        for (int i = 2; i < args.length; i++) {
            if (args[i].startsWith("sig=")) {
                // sig=<convention>:<type>,<type>...  with types float|int|ptr|byte
                String[] cv = args[i].substring(4).split(":", 2);
                java.util.List<ghidra.program.model.listing.Variable> ps = new java.util.ArrayList<>();
                int n = 0;
                for (String t : cv[1].split(",")) {
                    ghidra.program.model.data.DataType dt = t.equals("float") ? FloatDataType.dataType
                        : t.equals("ptr") ? ghidra.program.model.data.PointerDataType.dataType
                        : t.equals("byte") ? ghidra.program.model.data.ByteDataType.dataType
                        : ghidra.program.model.data.IntegerDataType.dataType;
                    ps.add(new ghidra.program.model.listing.ParameterImpl("p" + (++n), dt, currentProgram));
                }
                f.setCallingConvention(cv[0]);
                f.replaceParameters(ps, Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS, true,
                    SourceType.USER_DEFINED);
                println("signature: " + f.getCallingConventionName() + " " + f.getSignature());
                continue;
            }
            Function c = getFunctionAt(toAddr(Long.decode(args[i])));
            c.setReturnType(FloatDataType.dataType, SourceType.ANALYSIS);
            println("float return: " + c.getName() + " at " + c.getEntryPoint());
        }
        DecompInterface ifc = new DecompInterface();
        ifc.setOptions(new DecompileOptions());
        ifc.toggleCCode(true);
        ifc.openProgram(currentProgram);
        DecompileResults r = ifc.decompileFunction(f, 300, monitor);
        boolean ok = r != null && r.decompileCompleted() && r.getDecompiledFunction() != null;
        println(ok ? "decompile OK" : "decompile FAILED: " + (r == null ? "null" : r.getErrorMessage().trim()));
        if (ok) {
            try (PrintWriter w = new PrintWriter(new File(args[1]), StandardCharsets.UTF_8)) {
                w.printf("// VA 0x%08X  %s%n", f.getEntryPoint().getOffset(), f.getName(true));
                w.print(r.getDecompiledFunction().getC());
            }
        }
        ifc.dispose();
    }
}
