// Classify code-section byte runs that no function covers, and optionally
// create functions where the evidence allows.
// Usage: TriageUncoveredRuns.java <runs.tsv> <report.tsv> [create]
// Input columns: va, length, non_padding (tools: see the static-initializer
// finding; runs of non-padding bytes outside every function body).
// Report columns: va, length, first (address of first non-padding byte),
// kind (ehhandler | instructions | data | undefined), refs (references to `first`),
// ref_kinds, action.
// With `create`, a function is created at `first` when it holds (or
// disassembles to) instructions and something references it: a call, a jump
// from outside a function, or a data pointer. Unreferenced code is reported
// only. Output goes to the vault.
// @category PreCuDecomp

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.TreeSet;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;

public class TriageUncoveredRuns extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        boolean create = args.length > 2 && args[2].equals("create");
        Memory mem = currentProgram.getMemory();
        int nIns = 0, nData = 0, nUndef = 0, nEh = 0, made = 0, referenced = 0;
        try (PrintWriter out = new PrintWriter(args[1], StandardCharsets.UTF_8)) {
            out.println("va\tlength\tfirst\tkind\trefs\tref_kinds\taction");
            boolean header = true;
            for (String line : Files.readAllLines(new File(args[0]).toPath(), StandardCharsets.UTF_8)) {
                if (header) { header = false; continue; }
                if (monitor.isCancelled()) break;
                String[] c = line.split("\t");
                Address start = toAddr(Long.decode(c[0]));
                int len = Integer.parseInt(c[1]);
                Address first = start;
                for (int i = 0; i < len; i++) {
                    byte b = mem.getByte(start.add(i));
                    if (b != (byte) 0x90 && b != (byte) 0xCC && b != 0) { first = start.add(i); break; }
                }
                if (getFunctionContaining(first) != null) continue;  // covered since the list was made
                Instruction ins = getInstructionContaining(first);
                Data data = getDataContaining(first);
                String kind = ins != null ? "instructions" : (data != null && data.isDefined()) ? "data" : "undefined";
                // __ehhandler stub: mov eax, OFFSET FuncInfo ; jmp __CxxFrameHandler. Compiler-generated,
                // referenced from the owning function's prologue; counted separately, never a function.
                if ((mem.getByte(first) & 0xff) == 0xB8 && (mem.getByte(first.add(5)) & 0xff) == 0xE9) {
                    kind = "ehhandler";
                }
                TreeSet<String> kinds = new TreeSet<>();
                int refs = 0;
                for (Reference r : getReferencesTo(first)) {
                    refs++;
                    kinds.add(r.getReferenceType().getName());
                }
                String action = "none";
                if (refs > 0) referenced++;
                if (create && refs > 0 && !kind.equals("data") && !kind.equals("ehhandler")) {
                    boolean callish = false;
                    for (String k : kinds) {
                        if (k.contains("CALL") || k.equals("DATA") || k.contains("JUMP") || k.contains("PARAM")
                            || k.equals("READ")) callish = true;
                    }
                    if (callish) {
                        if (ins == null) {
                            new DisassembleCommand(first, null, true).applyTo(currentProgram, monitor);
                            ins = getInstructionAt(first);
                        }
                        if (ins != null && ins.getAddress().equals(first) && getFunctionContaining(first) == null) {
                            Function f = createFunction(first, null);
                            if (f != null) { made++; action = "created"; }
                        }
                    }
                }
                if (kind.equals("ehhandler")) nEh++;
                else if (kind.equals("instructions")) nIns++; else if (kind.equals("data")) nData++; else nUndef++;
                out.printf("0x%08X\t%d\t0x%08X\t%s\t%d\t%s\t%s%n", start.getOffset(), len, first.getOffset(), kind,
                    refs, String.join(",", kinds), action);
            }
        }
        println("runs: ehhandler=" + nEh + " instructions=" + nIns + " data=" + nData + " undefined=" + nUndef + " referenced=" + referenced
            + " functions created=" + made);
    }
}
