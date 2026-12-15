// Apply data/target/function_start_fixes.csv to the program.
// Usage: ApplyFunctionStartFixes.java <function_start_fixes.csv> <report.tsv>
//
// Rows: va,new_va,kind,reason. Review found Ghidra function entries that are
// not real function starts:
//   remove      code that belongs to the function before it (a split-off
//               epilogue after a call that does not return, code after a
//               try/catch, an unaligned piece of a larger body). The function
//               at va is removed and the function containing the byte before
//               va is re-created, so its body absorbs the piece.
//   move-entry  the real entry is new_va (for example `_except_handler3`, whose
//               Ghidra entry is the 8-byte "VC20XC00" signature in front of
//               it). The function at va is removed and one is created at
//               new_va, keeping its name.
//   add         va is a real function start that Ghidra swallowed into the
//               function before it (for example an implicit destructor right
//               after an atexit thunk). The containing function is removed, a
//               function is created at va, and the containing function is
//               re-created at its entry, so it now ends before va.
// Report columns: va, kind, result.
// @category PreCuDecomp

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

public class ApplyFunctionStartFixes extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        int done = 0, skipped = 0;
        try (PrintWriter rep = new PrintWriter(args[1], StandardCharsets.UTF_8)) {
            rep.println("va\tkind\tresult");
            boolean header = true;
            for (String l : Files.readAllLines(new File(args[0]).toPath(), StandardCharsets.UTF_8)) {
                if (header) { header = false; continue; }
                if (l.isBlank()) continue;
                String[] f = l.split(",", 4);
                Address a = toAddr(Long.decode(f[0].trim()));
                String kind = f[2].trim();
                if (kind.equals("add")) {
                    if (getFunctionAt(a) != null) { skipped++; rep.printf("%s\tadd\talready a function%n", a); continue; }
                    Function outer = getFunctionContaining(a);
                    Address e = outer != null ? outer.getEntryPoint() : null;
                    String on = outer != null ? outer.getName() : null;
                    SourceType os = outer != null ? outer.getSymbol().getSource() : null;
                    if (outer != null) removeFunction(outer);
                    if (getInstructionAt(a) == null) {
                        clearListing(a);
                        new DisassembleCommand(new AddressSet(a), null, true).applyTo(currentProgram, monitor);
                    }
                    new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
                    if (e != null) {
                        new CreateFunctionCmd(e).applyTo(currentProgram, monitor);
                        Function o = getFunctionAt(e);
                        if (o != null && os != SourceType.DEFAULT) o.setName(on, os);
                    }
                    rep.printf("%s\tadd\t%s%n", a, getFunctionAt(a) != null ? "created" + (e != null ? "; split from " + e : "") : "create failed");
                    done++;
                    continue;
                }
                Function fn = getFunctionAt(a);
                if (fn == null) { skipped++; rep.printf("%s\t%s\tno function at va%n", a, kind); continue; }
                String name = fn.getName();
                SourceType src = fn.getSymbol().getSource();
                if (kind.equals("remove")) {
                    removeFunction(fn);
                    Function outer = getFunctionContaining(a.subtract(1));
                    if (outer != null) {
                        Address e = outer.getEntryPoint();
                        String on = outer.getName();
                        SourceType os = outer.getSymbol().getSource();
                        removeFunction(outer);
                        new CreateFunctionCmd(e).applyTo(currentProgram, monitor);
                        Function o = getFunctionAt(e);
                        if (o != null && os != SourceType.DEFAULT) o.setName(on, os);
                        rep.printf("%s\tremove\tremoved; %s re-created (%s)%n", a, e,
                            o != null && o.getBody().contains(a) ? "absorbs piece" : "piece left as code");
                    } else {
                        rep.printf("%s\tremove\tremoved; no function before it%n", a);
                    }
                    done++;
                } else if (kind.equals("move-entry") && !f[1].isBlank()) {
                    Address b = toAddr(Long.decode(f[1].trim()));
                    removeFunction(fn);
                    Function old = getFunctionAt(b);
                    if (old != null) removeFunction(old);
                    if (getInstructionAt(b) == null) {
                        clearListing(b);
                        new DisassembleCommand(new AddressSet(b), null, true).applyTo(currentProgram, monitor);
                    }
                    new CreateFunctionCmd(b).applyTo(currentProgram, monitor);
                    Function nf = getFunctionAt(b);
                    if (nf != null && src != SourceType.DEFAULT) nf.setName(name, src);
                    rep.printf("%s\tmove-entry\t%s%n", a, nf != null ? "moved to " + b : "create failed at " + b);
                    done++;
                } else {
                    skipped++;
                    rep.printf("%s\t%s\tunknown kind%n", a, kind);
                }
            }
        }
        println("function start fixes applied=" + done + " skipped=" + skipped);
    }
}
