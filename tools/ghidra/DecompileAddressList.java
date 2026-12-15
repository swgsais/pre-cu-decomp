// Decompile a list of function entry addresses into one .c file per function.
// Usage: DecompileAddressList.java <address-list.txt> <out-dir> [timeoutSeconds]
// The address list has one hex VA per line; '#' starts a comment.
// Output belongs in the restricted vault, never in Git.
// @category PreCuDecomp

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class DecompileAddressList extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException("usage: DecompileAddressList <list.txt> <out-dir> [timeout]");
        }
        File outDir = new File(args[1]);
        outDir.mkdirs();
        int timeout = args.length > 2 ? Integer.parseInt(args[2]) : 120;

        DecompInterface ifc = new DecompInterface();
        ifc.setOptions(new DecompileOptions());
        ifc.toggleCCode(true);
        ifc.toggleSyntaxTree(false);
        if (!ifc.openProgram(currentProgram)) {
            throw new IllegalStateException("decompiler failed to open program: " + ifc.getLastMessage());
        }
        int ok = 0, failed = 0;
        try {
            for (String line : Files.readAllLines(new File(args[0]).toPath(), StandardCharsets.UTF_8)) {
                String t = line.replaceAll("#.*", "").trim();
                if (t.isEmpty() || monitor.isCancelled()) {
                    continue;
                }
                Address a = toAddr(Long.decode(t.startsWith("0x") ? t : "0x" + t));
                Function f = getFunctionAt(a);
                if (f == null) {
                    println("no function at " + a);
                    failed++;
                    continue;
                }
                DecompileResults r = ifc.decompileFunction(f, timeout, monitor);
                if (r == null || !r.decompileCompleted()) {
                    println("decompile failed at " + a + ": " + (r == null ? "null" : r.getErrorMessage()));
                    failed++;
                    continue;
                }
                File out = new File(outDir, String.format("%08X_%s.c", a.getOffset(),
                    f.getName().replaceAll("[^A-Za-z0-9_.-]", "_")));
                try (PrintWriter w = new PrintWriter(out, StandardCharsets.UTF_8)) {
                    w.printf("// VA 0x%08X  %s%n", a.getOffset(), f.getName(true));
                    w.print(r.getDecompiledFunction().getC());
                }
                ok++;
            }
        } finally {
            ifc.dispose();
        }
        println("decompiled " + ok + ", failed " + failed);
    }
}
