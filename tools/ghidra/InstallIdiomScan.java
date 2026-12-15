// Mine the install/remove idiom inside functions named X::install:
//   InstallTimer t("X::install");  ...  ExitChain::add(X::remove, "X::remove", 0, false);
// Usage: InstallIdiomScan.java <repo-root> <out.tsv>
// For each call inside an X::install, collect the immediate values pushed since
// the previous call. A call pushing the "X::remove" string votes its callee as
// ExitChain::add and names the pushed code pointer X::remove. A call pushing the
// "X::install" string votes its callee as InstallTimer::InstallTimer.
// Rows: kind, va, name, evidence, count
// @category PreCuDecomp

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;

public class InstallIdiomScan extends GhidraScript {

    String stringAt(long va) {
        try {
            Data d = getDataAt(toAddr(va));
            if (d != null && d.hasStringValue() && d.getValue() instanceof String s) return s;
        } catch (Exception e) { /* not an address */ }
        return null;
    }

    boolean isCode(long va) {
        MemoryBlock b = currentProgram.getMemory().getBlock(toAddr(va));
        return b != null && b.isExecute();
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        List<String> fn = Files.readAllLines(new File(args[0], "symbols/functions.csv").toPath(), StandardCharsets.UTF_8);
        Map<String, Long> installs = new TreeMap<>();
        for (int i = 1; i < fn.size(); i++) {
            String[] r = fn.get(i).split(",", -1);
            if (r.length > 6 && r[1].endsWith("::install") && r[6].contains("install-idiom")) {
                installs.put(r[1].substring(0, r[1].length() - "::install".length()), Long.decode(r[0]));
            }
        }
        Map<Long, Integer> exitChainVotes = new HashMap<>(), timerVotes = new HashMap<>();
        Map<Long, String> removes = new TreeMap<>();
        Set<Long> removeConflicts = new HashSet<>();
        for (var e : installs.entrySet()) {
            Function f = getFunctionAt(toAddr(e.getValue()));
            if (f == null) continue;
            String removeStr = e.getKey() + "::remove", installStr = e.getKey() + "::install";
            List<Long> pushed = new ArrayList<>();
            for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
                if (ins.getMnemonicString().equals("PUSH")) {
                    for (Object o : ins.getOpObjects(0)) if (o instanceof Scalar s) pushed.add(s.getUnsignedValue());
                    continue;
                }
                if (!ins.getFlowType().isCall()) continue;
                Address[] flows = ins.getFlows();
                long callee = flows.length == 1 ? flows[0].getOffset() : -1;
                boolean hasRemove = false, hasInstall = false;
                Long codePtr = null;
                for (long v : pushed) {
                    String s = stringAt(v);
                    if (removeStr.equals(s)) hasRemove = true;
                    else if (installStr.equals(s)) hasInstall = true;
                    else if (s == null && isCode(v)) codePtr = v;
                }
                if (callee >= 0 && hasRemove) {
                    exitChainVotes.merge(callee, 1, Integer::sum);
                    if (codePtr != null) {
                        String prev = removes.putIfAbsent(codePtr, removeStr);
                        if (prev != null && !prev.equals(removeStr)) removeConflicts.add(codePtr);
                    }
                }
                if (callee >= 0 && hasInstall) timerVotes.merge(callee, 1, Integer::sum);
                pushed.clear();
            }
        }
        try (PrintWriter out = new PrintWriter(args[1], StandardCharsets.UTF_8)) {
            out.println("kind\tva\tname\tevidence\tcount");
            exitChainVotes.entrySet().stream().max(Map.Entry.comparingByValue()).ifPresent(m ->
                out.printf("primitive\t0x%08X\tExitChain::add\tcallee-taking-remove-string\t%d%n", m.getKey(), m.getValue()));
            timerVotes.entrySet().stream().max(Map.Entry.comparingByValue()).ifPresent(m ->
                out.printf("primitive\t0x%08X\tInstallTimer::InstallTimer\tcallee-taking-install-string\t%d%n", m.getKey(), m.getValue()));
            for (var r : removes.entrySet()) {
                if (removeConflicts.contains(r.getKey())) continue;
                out.printf("remove\t0x%08X\t%s\texitchain-pointer-with-remove-string\t1%n", r.getKey(), r.getValue());
            }
        }
        println("installs=" + installs.size() + " exitChainCallees=" + exitChainVotes.size()
            + " timerCallees=" + timerVotes.size() + " removes=" + removes.size()
            + " removeConflicts=" + removeConflicts.size());
    }
}
