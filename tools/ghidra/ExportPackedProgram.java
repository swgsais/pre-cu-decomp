// Save the current program as a packed Ghidra file (.gzf): one portable file
// that restores the full analysed database on another machine with
//   analyzeHeadless <projects-dir> <project> -import <file.gzf> -noanalysis
// Usage: ExportPackedProgram.java <out.gzf>
// Output belongs in the data vault, never in this repo.
// @category PreCuDecomp

import java.io.File;

import ghidra.app.script.GhidraScript;

public class ExportPackedProgram extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("usage: ExportPackedProgram <out.gzf>");
        }
        File out = new File(args[0]);
        out.getParentFile().mkdirs();
        if (out.exists() && !out.delete()) {
            throw new IllegalStateException("cannot replace " + out);
        }
        currentProgram.getDomainFile().packFile(out, monitor);
        println("packed program written: " + out + " (" + out.length() + " bytes)");
    }
}
