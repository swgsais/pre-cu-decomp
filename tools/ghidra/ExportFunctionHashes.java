// Export an address-independent hash per function for cross-build matching.
// Usage: ExportFunctionHashes.java <out.tsv>
// Each instruction contributes its mnemonic and operands; registers, small
// constants and the text of referenced strings are kept, while any other address (in-image scalars,
// branch/call targets, memory references) becomes "A". The same source compiled
// into two builds therefore hashes equal even when code and data moved.
// Columns: entry, instructions, size, hash, calls, shape_hash
// EH funclets (Unwind@/Catch@) are skipped. Output goes to the vault.
// @category PreCuDecomp

import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.scalar.Scalar;

public class ExportFunctionHashes extends GhidraScript {
    long lo, hi;

    /** In-image address: the referenced string's text when it is a defined string, else "A". */
    String address(long v) {
        try {
            Data d = getDataAt(toAddr(v));
            if (d != null && d.hasStringValue() && d.getValue() instanceof String s) {
                return "S\"" + (s.length() > 96 ? s.substring(0, 96) : s) + "\"";
            }
        } catch (Exception e) { /* not a valid address */ }
        return "A";
    }

    String operand(Object o) {
        if (o instanceof Register r) return r.getName();
        if (o instanceof Address a) return address(a.getOffset());
        if (o instanceof Scalar s) {
            long v = s.getUnsignedValue();
            return (v >= lo && v < hi) ? address(v) : Long.toHexString(v);
        }
        return "?";
    }

    static String hex(byte[] digest) {
        StringBuilder h = new StringBuilder();
        for (byte b : digest) h.append(String.format("%02x", b));
        return h.toString();
    }

    @Override
    protected void run() throws Exception {
        lo = currentProgram.getMinAddress().getOffset();
        hi = currentProgram.getMaxAddress().getOffset() + 1;
        int n = 0;
        try (PrintWriter out = new PrintWriter(getScriptArgs()[0], StandardCharsets.UTF_8)) {
            out.println("entry\tinstructions\tsize\thash\tcalls\tshape_hash");
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (monitor.isCancelled()) break;
                String nm = f.getName();
                if (nm.startsWith("Unwind@") || nm.startsWith("Catch") || f.isThunk()) continue;
                // hash:       exact modulo addresses (strings kept as text)
                // shape_hash: tolerant of build settings and layout drift:
                //   - displacement constants inside memory operands are masked
                //     ([reg+0xa4] -> [reg+D]): shifted class-member offsets still match;
                //   - frame-pointer prologue/epilogue (push ebp / mov ebp,esp / pop ebp /
                //     mov esp,ebp / leave) is dropped and EBP/ESP memory bases become SP:
                //     the Pre-CU build keeps frame pointers, the CU build omits them.
                MessageDigest md = MessageDigest.getInstance("SHA-1");
                MessageDigest shape = MessageDigest.getInstance("SHA-1");
                int count = 0, calls = 0;
                StringBuilder sb = new StringBuilder(), sh = new StringBuilder();
                for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                    sb.setLength(0);
                    sh.setLength(0);
                    sb.append(ins.getMnemonicString());
                    String text = ins.toString();
                    boolean frameOp = text.equals("PUSH EBP") || text.equals("MOV EBP,ESP") || text.equals("POP EBP")
                        || text.equals("MOV ESP,EBP") || text.equals("LEAVE");
                    sh.append(ins.getMnemonicString());
                    boolean flowRef = ins.getFlowType().isCall() || ins.getFlowType().isJump();
                    if (ins.getFlowType().isCall()) calls++;
                    for (int i = 0; i < ins.getNumOperands(); i++) {
                        sb.append(i == 0 ? ' ' : ',');
                        sh.append(i == 0 ? ' ' : ',');
                        if (flowRef) {
                            String t = ins.getRegister(i) != null ? ins.getRegister(i).getName() : "A";
                            sb.append(t);
                            sh.append(t);
                            continue;
                        }
                        boolean memory = OperandType.isDynamic(ins.getOperandType(i));
                        for (Object o : ins.getOpObjects(i)) {
                            String t = operand(o);
                            sb.append(t).append('|');
                            String s = t;
                            if (memory && o instanceof Scalar && !t.startsWith("S\"") && !t.equals("A")) s = "D";
                            else if (memory && (t.equals("EBP") || t.equals("ESP"))) s = "SP";
                            sh.append(s).append('|');
                        }
                    }
                    sb.append('\n');
                    sh.append('\n');
                    md.update(sb.toString().getBytes(StandardCharsets.UTF_8));
                    if (!frameOp) shape.update(sh.toString().getBytes(StandardCharsets.UTF_8));
                    count++;
                }
                out.printf("0x%08X\t%d\t%d\t%s\t%d\t%s%n", f.getEntryPoint().getOffset(), count,
                    f.getBody().getNumAddresses(), hex(md.digest()), calls, hex(shape.digest()));
                n++;
            }
        }
        println("hashed " + n + " functions");
    }
}
