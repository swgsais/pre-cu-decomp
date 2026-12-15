// Create functions at RTTI-verified vtable slot targets that analysis missed.
// Usage: CreateVtableSlotFunctions.java <repo-root> <report.tsv>
// Evidence rule (docs/function-status.md): the slot belongs to a vtable whose
// complete object locator resolved to a type descriptor (signal 1), and the
// target disassembles into a function body that the function creator accepts
// (signal 2). Targets that fail either check are reported, not forced.
// @category PreCuDecomp

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import java.util.TreeMap;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class CreateVtableSlotFunctions extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) throw new IllegalArgumentException("usage: <repo-root> <report.tsv>");
        List<String> lines = Files.readAllLines(new File(args[0], "data/rtti/vtable_slots.csv").toPath(),
            StandardCharsets.UTF_8);
        // target -> first "class@vtable#slot" that references it
        TreeMap<Long, String> targets = new TreeMap<>();
        for (int i = 1; i < lines.size(); i++) {
            String l = lines.get(i);
            // class may be quoted and contain commas; the last three fields are plain.
            int c3 = l.lastIndexOf(','), c2 = l.lastIndexOf(',', c3 - 1), c1 = l.lastIndexOf(',', c2 - 1);
            long t = Long.decode(l.substring(c3 + 1).trim());
            targets.putIfAbsent(t, l.substring(0, c1) + "@" + l.substring(c1 + 1, c2) + "#" + l.substring(c2 + 1, c3));
        }
        int existing = 0, created = 0, failed = 0;
        try (PrintWriter rep = new PrintWriter(args[1], StandardCharsets.UTF_8)) {
            rep.println("target\tresult\tfirst_reference");
            for (var e : targets.entrySet()) {
                if (monitor.isCancelled()) break;
                Address a = toAddr(e.getKey());
                if (getFunctionAt(a) != null) { existing++; continue; }
                Function containing = getFunctionContaining(a);
                if (containing != null) {
                    rep.printf("0x%08X\tinside:%s\t%s%n", e.getKey(), containing.getEntryPoint(), e.getValue());
                    failed++;
                    continue;
                }
                Instruction ins = getInstructionAt(a);
                if (ins == null) {
                    new DisassembleCommand(new AddressSet(a), null, true).applyTo(currentProgram, monitor);
                    ins = getInstructionAt(a);
                }
                if (ins == null) {
                    rep.printf("0x%08X\tno-disassembly\t%s%n", e.getKey(), e.getValue());
                    failed++;
                    continue;
                }
                new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
                if (getFunctionAt(a) != null) {
                    created++;
                    rep.printf("0x%08X\tcreated\t%s%n", e.getKey(), e.getValue());
                } else {
                    failed++;
                    rep.printf("0x%08X\tcreate-failed\t%s%n", e.getKey(), e.getValue());
                }
            }
        }
        println("slot targets=" + targets.size() + " existing=" + existing + " created=" + created + " failed=" + failed);
    }
}
