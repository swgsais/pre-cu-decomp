// Decompile every function in the program, in parallel, one .c file per function.
// Usage: DecompileAll.java <out-dir> [timeoutSeconds]
// Layout: <out-dir>/<VA high 16 bits>/<VA>.c plus <out-dir>/index.tsv
// (va, name, status). File names depend only on the address, so reruns after
// renames overwrite in place. Existing files are skipped unless the third
// argument is "force". Output belongs in the data vault, never in this repo.
// @category PreCuDecomp

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.parallel.DecompileConfigurer;
import ghidra.app.decompiler.parallel.DecompilerCallback;
import ghidra.app.decompiler.parallel.ParallelDecompiler;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.util.task.TaskMonitor;

public class DecompileAll extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("usage: DecompileAll <out-dir> [timeout] [force]");
        }
        final File outDir = new File(args[0]);
        outDir.mkdirs();
        final int timeout = args.length > 1 ? Integer.parseInt(args[1]) : 120;
        final boolean force = args.length > 2 && args[2].equals("force");

        List<Function> todo = new ArrayList<>();
        final List<String> index = Collections.synchronizedList(new ArrayList<>());
        int skipped = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            if (f.isExternal()) {
                continue;
            }
            if (!force && fileFor(outDir, f).exists()) {
                index.add(row(f, "ok"));
                skipped++;
                continue;
            }
            todo.add(f);
        }
        println("functions to decompile: " + todo.size() + ", already present: " + skipped);

        final AtomicInteger ok = new AtomicInteger();
        final AtomicInteger failed = new AtomicInteger();
        final AtomicInteger done = new AtomicInteger();
        final int total = todo.size();

        DecompileConfigurer configurer = new DecompileConfigurer() {
            @Override
            public void configure(DecompInterface d) {
                d.setOptions(new DecompileOptions());
                d.toggleCCode(true);
                d.toggleSyntaxTree(false);
            }
        };
        DecompilerCallback<Void> callback = new DecompilerCallback<Void>(currentProgram, configurer) {
            @Override
            public Void process(DecompileResults r, TaskMonitor m) throws Exception {
                Function f = r.getFunction();
                String status;
                if (!r.decompileCompleted() || r.getDecompiledFunction() == null) {
                    String msg = r.getErrorMessage();
                    status = "failed: " + (msg == null ? "" : msg.replaceAll("\\s+", " ").trim());
                    failed.incrementAndGet();
                } else {
                    File out = fileFor(outDir, f);
                    out.getParentFile().mkdirs();
                    try (PrintWriter w = new PrintWriter(out, StandardCharsets.UTF_8)) {
                        w.printf("// VA 0x%08X  %s%n", f.getEntryPoint().getOffset(), f.getName(true));
                        w.print(r.getDecompiledFunction().getC());
                    }
                    status = "ok";
                    ok.incrementAndGet();
                }
                index.add(row(f, status));
                int n = done.incrementAndGet();
                if (n % 5000 == 0) {
                    println("progress " + n + "/" + total + " ok=" + ok.get() + " failed=" + failed.get());
                }
                return null;
            }
        };
        callback.setTimeout(timeout);
        try {
            ParallelDecompiler.decompileFunctions(callback, todo, monitor);
        } finally {
            callback.dispose();
        }

        List<String> rows = new ArrayList<>(index);
        Collections.sort(rows);
        try (PrintWriter w = new PrintWriter(new File(outDir, "index.tsv"), StandardCharsets.UTF_8)) {
            w.print("va\tname\tstatus\n");
            for (String r : rows) {
                w.print(r);
                w.print("\n");
            }
        }
        println("decompiled " + ok.get() + ", failed " + failed.get() + ", skipped " + skipped);
    }

    private static File fileFor(File outDir, Function f) {
        long va = f.getEntryPoint().getOffset();
        return new File(new File(outDir, String.format("%04X", va >>> 16)), String.format("%08X.c", va));
    }

    private static String row(Function f, String status) {
        return String.format("0x%08X\t%s\t%s", f.getEntryPoint().getOffset(), f.getName(true), status);
    }
}
