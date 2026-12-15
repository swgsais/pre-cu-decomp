// Create functions at library-signature starts that Ghidra has not created.
// Usage: CreateLibraryFunctions.java <lib_signature_starts.csv> <report.tsv>
//
// Input: data/target/lib_signature_starts.csv from tools/python/lib_signatures.py
// (va,name,library,object): a library function whose exact bytes (relocated
// fields masked) occur once inside that library's linked region, at an address
// where no function starts. Usually auto-analysis merged it into the function
// before it (no call reaches it, only a pointer or nothing).
//
// When the start lies inside another function's body, that function is
// removed, the library function is created first, and the outer function is
// created again so that its body stops at the new entry. Each created function
// gets the library name (SourceType.IMPORTED). Report columns:
//   va, result (created | split:<outer> | existing | no-disassembly | create-failed), name
// @category PreCuDecomp

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

public class CreateLibraryFunctions extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        List<String> lines = Files.readAllLines(new File(args[0]).toPath(), StandardCharsets.UTF_8);
        int created = 0, split = 0, existing = 0, failed = 0;
        try (PrintWriter rep = new PrintWriter(args[1], StandardCharsets.UTF_8)) {
            rep.println("va\tresult\tname");
            for (int i = 1; i < lines.size() && !monitor.isCancelled(); i++) {
                String l = lines.get(i);
                // name may be quoted and contain commas; va is the first field,
                // library and object the last two.
                int c0 = l.indexOf(','), c3 = l.lastIndexOf(','), c2 = l.lastIndexOf(',', c3 - 1);
                Address a = toAddr(Long.decode(l.substring(0, c0)));
                String name = l.substring(c0 + 1, c2);
                if (name.startsWith("\"") && name.endsWith("\"")) name = name.substring(1, name.length() - 1).replace("\"\"", "\"");
                if (getFunctionAt(a) != null) {
                    existing++;
                    rep.printf("%s\texisting\t%s%n", a, name);
                    continue;
                }
                Function outer = getFunctionContaining(a);
                Address outerEntry = outer == null ? null : outer.getEntryPoint();
                String outerName = outer == null ? null : outer.getName();
                SourceType outerSource = outer == null ? null : outer.getSymbol().getSource();
                if (outer != null) removeFunction(outer);
                if (getInstructionAt(a) == null) {
                    clearListing(a);
                    new DisassembleCommand(new AddressSet(a), null, true).applyTo(currentProgram, monitor);
                }
                if (getInstructionAt(a) == null) {
                    failed++;
                    rep.printf("%s\tno-disassembly\t%s%n", a, name);
                } else {
                    new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
                    Function f = getFunctionAt(a);
                    if (f == null) {
                        failed++;
                        rep.printf("%s\tcreate-failed\t%s%n", a, name);
                    } else {
                        try {
                            f.setName(name.replace(' ', '_'), SourceType.IMPORTED);
                        } catch (Exception e) {
                            // names with template punctuation stay at the default; the registry holds the name
                        }
                        if (outer != null) { split++; rep.printf("%s\tsplit:%s\t%s%n", a, outerEntry, name); }
                        else { created++; rep.printf("%s\tcreated\t%s%n", a, name); }
                    }
                }
                if (outerEntry != null && getFunctionAt(outerEntry) == null) {
                    new CreateFunctionCmd(outerEntry).applyTo(currentProgram, monitor);
                    Function o = getFunctionAt(outerEntry);
                    if (o != null && outerSource != SourceType.DEFAULT) {
                        try { o.setName(outerName, outerSource); } catch (Exception e) { /* keep default */ }
                    }
                }
            }
        }
        println("library starts: created=" + created + " split=" + split + " existing=" + existing + " failed=" + failed);
    }
}
