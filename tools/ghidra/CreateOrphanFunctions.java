// Create functions in code-section runs that nothing references.
// Usage: CreateOrphanFunctions.java <triage-report.tsv> <report.tsv> [minLength]
//
// Input: the report of TriageUncoveredRuns.java. For each run of kind
// `undefined` or unreferenced `instructions` of at least minLength bytes
// (default 16), the script walks the run: at each first non-padding byte that
// follows padding or the run start it disassembles and, when the code flows
// to a return or jump without hitting undecodable bytes, creates a function.
// It then continues after that function's body.
//
// These are functions with no caller and no pointer to them (unused library
// code the linker kept). The two signals required by docs/function-status.md
// are the alignment after padding and a body that decodes cleanly to an exit.
// Report columns: va, size, run, exit (ret | jmp | none). Output goes to the vault.
// @category PreCuDecomp

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;

public class CreateOrphanFunctions extends GhidraScript {
    private boolean pad(byte b) {
        return b == (byte) 0x90 || b == (byte) 0xCC || b == 0;
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        int minLen = args.length > 2 ? Integer.parseInt(args[2]) : 16;
        Memory mem = currentProgram.getMemory();
        int made = 0, rejected = 0;
        try (PrintWriter out = new PrintWriter(args[1], StandardCharsets.UTF_8)) {
            out.println("va\tsize\trun\texit");
            boolean header = true;
            for (String line : Files.readAllLines(new File(args[0]).toPath(), StandardCharsets.UTF_8)) {
                if (header) { header = false; continue; }
                if (monitor.isCancelled()) break;
                String[] c = line.split("\t");
                String kind = c[3];
                int refs = Integer.parseInt(c[4]);
                int len = Integer.parseInt(c[1]);
                if (len < minLen || refs > 0 || !(kind.equals("undefined") || kind.equals("instructions"))) continue;
                Address start = toAddr(Long.decode(c[0]));
                Address end = start.add(len - 1);
                Address a = start;
                while (a.compareTo(end) <= 0) {
                    if (pad(mem.getByte(a)) || getFunctionContaining(a) != null) { a = a.add(1); continue; }
                    if (getDataContaining(a) != null && getDataContaining(a).isDefined()) { a = a.add(1); continue; }
                    Instruction ins = getInstructionAt(a);
                    if (ins == null && getInstructionContaining(a) == null) {
                        new DisassembleCommand(a, new AddressSet(a, end), true).applyTo(currentProgram, monitor);
                        ins = getInstructionAt(a);
                    }
                    if (ins == null) { rejected++; a = a.add(1); while (a.compareTo(end) <= 0 && !pad(mem.getByte(a))) a = a.add(1); continue; }
                    Function f = createFunction(a, null);
                    if (f == null) { rejected++; a = a.add(1); while (a.compareTo(end) <= 0 && !pad(mem.getByte(a))) a = a.add(1); continue; }
                    String exit = "none";
                    for (Instruction i : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                        if (i.getFlowType().isTerminal()) exit = "ret";
                        else if (i.getFlowType().isJump() && !i.getFlowType().isConditional() && exit.equals("none")) exit = "jmp";
                    }
                    if (exit.equals("none")) {
                        removeFunction(f);
                        rejected++;
                        a = a.add(1);
                        while (a.compareTo(end) <= 0 && !pad(mem.getByte(a))) a = a.add(1);
                        continue;
                    }
                    made++;
                    out.printf("0x%08X\t%d\t0x%08X\t%s%n", a.getOffset(), f.getBody().getNumAddresses(), start.getOffset(), exit);
                    Address next = f.getBody().getMaxAddress().add(1);
                    a = next.compareTo(a) > 0 ? next : a.add(1);
                }
            }
        }
        println("orphan functions created=" + made + " rejected starts=" + rejected);
    }
}
