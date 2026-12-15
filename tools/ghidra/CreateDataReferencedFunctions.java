// Create functions at code addresses that are referenced as data but lie in no function.
// Usage: CreateDataReferencedFunctions.java <report.tsv> [maxSize]
//
// Member-function callbacks handed to MessageDispatch `connect`, ExitChain::add
// and similar take the function's address as an immediate operand
// (`push offset X`, `mov [esp+n], offset X`). Auto-analysis records a data
// reference to X but, when nothing calls X, often leaves it as a bare label.
// Small bodies (a 9-byte `call update; ret 4`) are also below the orphan pass's
// minimum length, so neither earlier pass creates them.
//
// For every reference whose source is an instruction inside a function and
// whose target is in .text, not inside any function, not padding (0xCC/0x90)
// and decodes to an instruction, this disassembles from the target and creates
// a function when the flow reaches a return or a jump without undecodable
// bytes and the body is at most maxSize bytes (default 4096). Report columns:
//   va, size, referenced_from, result (created | create-failed | no-exit)
// @category PreCuDecomp

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.TreeMap;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

public class CreateDataReferencedFunctions extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        long maxSize = args.length > 1 ? Long.decode(args[1]) : 4096;
        MemoryBlock text = currentProgram.getMemory().getBlock(".text");
        Address lo = text.getStart(), hi = text.getEnd();
        TreeMap<Address, Address> targets = new TreeMap<>();
        ReferenceIterator it = currentProgram.getReferenceManager().getReferenceIterator(lo);
        while (it.hasNext() && !monitor.isCancelled()) {
            Reference r = it.next();
            Address to = r.getToAddress();
            if (!to.isMemoryAddress() || to.compareTo(lo) < 0 || to.compareTo(hi) > 0) continue;
            if (!r.getReferenceType().isData()) continue;
            Address from = r.getFromAddress();
            if (getInstructionAt(from) == null || getFunctionContaining(from) == null) continue;
            if (getFunctionContaining(to) != null) continue;
            targets.putIfAbsent(to, from);
        }
        int created = 0, failed = 0, noexit = 0;
        try (PrintWriter rep = new PrintWriter(args[0], StandardCharsets.UTF_8)) {
            rep.println("va\tsize\treferenced_from\tresult");
            for (var e : targets.entrySet()) {
                if (monitor.isCancelled()) break;
                Address a = e.getKey();
                if (getFunctionContaining(a) != null) continue;  // covered by one created earlier in this loop
                int b = getByte(a) & 0xff;
                if (b == 0xCC || b == 0x90) continue;
                // `__ehhandler` stub: mov eax, offset FuncInfo; jmp ___CxxFrameHandler.
                // The prologue's `push offset` makes it data-referenced, but the
                // project does not treat these stubs as functions.
                if (b == 0xB8 && (getByte(a.add(5)) & 0xff) == 0xE9) continue;
                if (getInstructionAt(a) == null) {
                    if (getDataAt(a) != null) continue;  // typed data in .text (jump tables, strings): leave it
                    new DisassembleCommand(new AddressSet(a), null, true).applyTo(currentProgram, monitor);
                }
                Instruction ins = getInstructionAt(a);
                if (ins == null) continue;
                // walk straight-line flow to an exit
                boolean exit = false;
                long size = 0;
                Instruction cur = ins;
                while (cur != null && size <= maxSize) {
                    size = cur.getMaxAddress().subtract(a) + 1;
                    String m = cur.getMnemonicString();
                    if (m.startsWith("RET") || m.equals("JMP")) { exit = true; break; }
                    cur = getInstructionAfter(cur);
                    if (cur != null && getFunctionAt(cur.getAddress()) != null) break;
                }
                if (!exit) { noexit++; rep.printf("%s\t%d\t%s\tno-exit%n", a, size, e.getValue()); continue; }
                new CreateFunctionCmd(a).applyTo(currentProgram, monitor);
                Function f = getFunctionAt(a);
                if (f == null) { failed++; rep.printf("%s\t%d\t%s\tcreate-failed%n", a, size, e.getValue()); continue; }
                created++;
                rep.printf("%s\t%d\t%s\tcreated%n", a, f.getBody().getNumAddresses(), e.getValue());
            }
        }
        println("data-referenced code targets=" + targets.size() + " created=" + created + " failed=" + failed
            + " no-exit=" + noexit);
    }
}
