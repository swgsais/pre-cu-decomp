// Create functions for the CRT dynamic-initializer table (__xc_a .. __xc_z).
// Usage: CreateStaticInitFunctions.java <table start VA> <entry count> <report.tsv>
//
// VC6 emits, per namespace-scope object that needs dynamic initialization:
//   $E_stub:   call $E_init ; jmp $E_atexit      (or: jmp $E_init when there is no destructor)
//   $E_init:   construct / compute the object
//   $E_atexit: push $E_dtor ; call _atexit ; pop ecx ; ret
//   $E_dtor:   destroy the object
// Only the stub is referenced, from a pointer table at the start of .data that
// _initterm walks. Auto-analysis does not follow that table, so none of these
// functions exist after a default analysis.
//
// For every non-null table entry this script types the slot as a pointer,
// disassembles the stub and creates functions for the stub and for each of the
// helpers it can prove from the instruction pattern. Report columns:
//   index, stub, kind (call-jmp | jmp | other), init, atexit, dtor, created
// Output goes to the vault.
// @category PreCuDecomp

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.SourceType;

public class CreateStaticInitFunctions extends GhidraScript {
    private int created = 0;

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        Address table = toAddr(Long.decode(args[0]));
        int count = Integer.decode(args[1]);
        Memory mem = currentProgram.getMemory();
        Address textMin = mem.getBlock(".text").getStart();
        Address textMax = mem.getBlock(".text").getEnd();
        int stubs = 0, callJmp = 0, jmpOnly = 0, other = 0;

        try (PrintWriter out = new PrintWriter(args[2], StandardCharsets.UTF_8)) {
            out.println("index\tstub\tkind\tinit\tatexit\tdtor\tcreated");
            for (int i = 0; i < count && !monitor.isCancelled(); i++) {
                Address slot = table.add(4L * i);
                long v = mem.getInt(slot) & 0xffffffffL;
                if (v == 0) continue;
                Address stub = toAddr(v);
                if (stub.compareTo(textMin) < 0 || stub.compareTo(textMax) > 0) continue;
                try {
                    clearListing(slot, slot.add(3));
                    createData(slot, PointerDataType.dataType);
                } catch (Exception e) {
                    // slot already typed; the reference is what matters
                }
                int before = created;
                String kind = "other";
                Address init = null, atexit = null, dtor = null;
                Instruction first = disasm(stub);
                if (first != null) {
                    String m = first.getMnemonicString();
                    if (m.equals("CALL") && first.getFlows().length == 1) {
                        init = first.getFlows()[0];
                        Instruction second = disasm(first.getMaxAddress().add(1));
                        if (second != null && second.getMnemonicString().equals("JMP") && second.getFlows().length == 1) {
                            kind = "call-jmp";
                            atexit = second.getFlows()[0];
                            Instruction push = disasm(atexit);
                            if (push != null && push.getMnemonicString().equals("PUSH")) {
                                Object[] ops = push.getOpObjects(0);
                                if (ops.length == 1 && ops[0] instanceof Scalar) {
                                    Address d = toAddr(((Scalar) ops[0]).getUnsignedValue());
                                    if (d.compareTo(textMin) >= 0 && d.compareTo(textMax) <= 0) dtor = d;
                                } else if (ops.length == 1 && ops[0] instanceof Address) {
                                    dtor = (Address) ops[0];
                                }
                            }
                        }
                    } else if (m.equals("JMP") && first.getFlows().length == 1) {
                        kind = "jmp";
                        init = first.getFlows()[0];
                    }
                }
                // helpers first, so the stub's jump is a tail call and not part of its body
                if (dtor != null) make(dtor);
                if (atexit != null) make(atexit);
                if (init != null) make(init);
                make(stub);
                stubs++;
                if (kind.equals("call-jmp")) callJmp++; else if (kind.equals("jmp")) jmpOnly++; else other++;
                out.printf("%d\t0x%08X\t%s\t%s\t%s\t%s\t%d%n", i, stub.getOffset(), kind, hex(init), hex(atexit),
                    hex(dtor), created - before);
            }
        }
        createLabel(table, "__xc_a", true, SourceType.ANALYSIS);
        println("stubs=" + stubs + " call-jmp=" + callJmp + " jmp=" + jmpOnly + " other=" + other
            + " functions created=" + created);
    }

    private static String hex(Address a) {
        return a == null ? "" : String.format("0x%08X", a.getOffset());
    }

    private Instruction disasm(Address a) {
        Instruction ins = getInstructionAt(a);
        if (ins == null) {
            new DisassembleCommand(a, null, true).applyTo(currentProgram, monitor);
            ins = getInstructionAt(a);
        }
        return ins;
    }

    private void make(Address a) {
        if (getFunctionAt(a) != null) return;
        if (getFunctionContaining(a) != null) return;  // inside an existing body: leave it
        if (disasm(a) == null) return;
        Function f = createFunction(a, null);
        if (f != null) created++;
    }
}
