// Locate constructors and destructors from vtable stores.
// Usage: FindCtorsDtors.java <repo-root> <out.tsv>
//
// Destructor ~C (strong): the first called function inside C::deleting_destructor
//   (named in symbols/functions.csv) that itself stores C's primary vtable.
// Other candidates store C's primary vtable through `this` (ECX at entry or a
//   copy of it), and every vtable they store through `this` belongs to C or an
//   ancestor; factories that construct into fresh memory fail the `this` test.
//   Store order then decides the kind:
//     ancestors stored, then own            -> constructor (strong)
//     own stored, then ancestors            -> destructor  (tentative)
//     own only, after a call (base ctor)    -> constructor (tentative)
//     own only, before any call (base dtor) -> destructor  (tentative)
//     root class with own store only        -> undecidable, skipped
// Output is a proposal list; tools/python/merge_ghidra_names.py merges it.
// @category PreCuDecomp

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.Reference;

public class FindCtorsDtors extends GhidraScript {

    Map<Long, String> primaryVtables = new HashMap<>();   // vtable VA -> class
    Map<String, Set<String>> ancestors = new HashMap<>(); // class -> all bases
    Set<String> polymorphic = new HashSet<>();             // classes with a primary vtable

    static List<String> csv(String line) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean q = false;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (q) {
                if (c == '"' && i + 1 < line.length() && line.charAt(i + 1) == '"') { cur.append('"'); i++; }
                else if (c == '"') q = false;
                else cur.append(c);
            } else if (c == '"') q = true;
            else if (c == ',') { out.add(cur.toString()); cur.setLength(0); }
            else cur.append(c);
        }
        out.add(cur.toString());
        return out;
    }

    static final Set<String> VOLATILE = Set.of("EAX", "ECX", "EDX");

    /**
     * Classes whose primary vtable `f` stores at [reg+0]. With thisOnly, only
     * stores through ECX-at-entry (or a register copied from it, tracked
     * linearly; volatile registers die at calls) count.
     */
    /** Is `f` called (or jumped to) from an MSVC EH unwind funclet? */
    boolean calledFromUnwind(Function f) {
        for (Reference r : getReferencesTo(f.getEntryPoint())) {
            Function from = getFunctionContaining(r.getFromAddress());
            if (from != null && from.getName().startsWith("Unwind@")) return true;
        }
        return false;
    }

    /** Calls seen before the first store of each class, filled by storedClasses. */
    Map<String, Integer> callsBefore = new HashMap<>();

    Set<String> storedClasses(Function f, boolean thisOnly) {
        Set<String> out = new LinkedHashSet<>();
        Set<String> thisRegs = new HashSet<>(Set.of("ECX"));
        callsBefore.clear();
        int calls = 0;
        for (Instruction ins : currentProgram.getListing().getInstructions(f.getBody(), true)) {
            String mn = ins.getMnemonicString();
            if (ins.getFlowType().isCall()) {
                thisRegs.removeAll(VOLATILE);
                calls++;
                continue;
            }
            if (!mn.equals("MOV") || ins.getNumOperands() != 2) continue;
            Register dreg = ins.getRegister(0);
            if (dreg != null) { // register destination: track copies of this
                Register sreg = ins.getRegister(1);
                if (sreg != null && thisRegs.contains(sreg.getName())) thisRegs.add(dreg.getName());
                else thisRegs.remove(dreg.getName());
                continue;
            }
            Object[] dst = ins.getOpObjects(0);
            if (dst.length != 1 || !(dst[0] instanceof Register base)) continue; // [reg] only
            if (thisOnly && !thisRegs.contains(base.getName())) continue;
            for (Object o : ins.getOpObjects(1)) {
                if (o instanceof Scalar sc) {
                    String c = primaryVtables.get(sc.getUnsignedValue());
                    if (c != null && out.add(c)) callsBefore.put(c, calls);
                }
            }
        }
        return out;
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        File root = new File(args[0]);
        List<String> vt = Files.readAllLines(new File(root, "data/rtti/vtables.csv").toPath(), StandardCharsets.UTF_8);
        List<String> head = csv(vt.get(0));
        int ci = head.indexOf("class"), vi = head.indexOf("vtable"), oi = head.indexOf("subobject_offset");
        for (int i = 1; i < vt.size(); i++) {
            List<String> r = csv(vt.get(i));
            if (r.get(oi).equals("0")) {
                primaryVtables.put(Long.decode(r.get(vi)), r.get(ci));
                polymorphic.add(r.get(ci));
            }
        }
        List<String> bs = Files.readAllLines(new File(root, "data/rtti/bases.csv").toPath(), StandardCharsets.UTF_8);
        for (int i = 1; i < bs.size(); i++) {
            List<String> r = csv(bs.get(i));
            ancestors.computeIfAbsent(r.get(0), k -> new HashSet<>()).add(r.get(1));
        }
        Map<String, Long> deletingDtor = new HashMap<>();
        List<String> fn = Files.readAllLines(new File(root, "symbols/functions.csv").toPath(), StandardCharsets.UTF_8);
        for (int i = 1; i < fn.size(); i++) {
            List<String> r = csv(fn.get(i));
            if (r.size() > 1 && r.get(1).endsWith("::deleting_destructor")) {
                deletingDtor.put(r.get(1).substring(0, r.get(1).length() - "::deleting_destructor".length()),
                    Long.decode(r.get(0)));
            }
        }

        int dtors = 0, ctors = 0, rejected = 0;
        Set<Long> claimed = new HashSet<>();
        try (PrintWriter out = new PrintWriter(args[1], StandardCharsets.UTF_8)) {
            out.println("va\tclass\tkind\tconfidence\tevidence");
            // 1. destructors via deleting destructors
            for (var e : deletingDtor.entrySet()) {
                Function dd = getFunctionAt(toAddr(e.getValue()));
                if (dd == null) continue;
                claimed.add(e.getValue());
                Function first = null;
                for (Instruction ins : currentProgram.getListing().getInstructions(dd.getBody(), true)) {
                    if (!ins.getFlowType().isCall()) continue;
                    Address[] flows = ins.getFlows();
                    if (flows.length == 1) first = getFunctionAt(flows[0]);
                    break;
                }
                if (first != null && storedClasses(first, false).contains(e.getKey())) {
                    out.printf("0x%08X\t%s\tdestructor\tstrong\tcalled-first-by-deleting-dtor;stores-vtable%n",
                        first.getEntryPoint().getOffset(), e.getKey());
                    claimed.add(first.getEntryPoint().getOffset());
                    dtors++;
                }
            }
            // 2. constructors: every code reference to a primary vtable
            for (var e : primaryVtables.entrySet()) {
                String cls = e.getValue();
                Set<String> anc = ancestors.getOrDefault(cls, Set.of());
                Set<Long> seen = new HashSet<>();
                for (Reference ref : getReferencesTo(toAddr(e.getKey()))) {
                    Function f = getFunctionContaining(ref.getFromAddress());
                    if (f == null || f.getName().startsWith("Unwind@") || f.getName().startsWith("Catch")) continue;
                    long entry = f.getEntryPoint().getOffset();
                    if (!seen.add(entry) || claimed.contains(entry)) continue;
                    Set<String> stored = storedClasses(f, true);
                    if (!stored.contains(cls)) { rejected++; continue; }
                    boolean chain = true;
                    for (String s : stored) if (!s.equals(cls) && !anc.contains(s)) { chain = false; break; }
                    if (!chain) { rejected++; continue; }
                    // Order discriminates constructors from destructors:
                    //   ctor: base ctor (call or inlined ancestor store) BEFORE own vtable store
                    //   dtor: own vtable store FIRST, then base dtor (call or ancestor store)
                    List<String> order = new ArrayList<>(stored);
                    int own = order.indexOf(cls);
                    boolean ancBefore = own > 0, ancAfter = own < order.size() - 1;
                    int before = callsBefore.getOrDefault(cls, 0);
                    boolean polyBase = false;
                    for (String a : anc) if (polymorphic.contains(a)) { polyBase = true; break; }
                    String kind, conf, ev;
                    if (ancBefore && !ancAfter) {
                        kind = "constructor"; conf = "strong"; ev = "ancestor-vtables-then-own";
                    } else if (ancAfter && !ancBefore) {
                        kind = "destructor"; conf = "tentative"; ev = "own-vtable-then-ancestors";
                    } else if (!ancBefore && !ancAfter && polyBase && before > 0) {
                        kind = "constructor"; conf = "tentative"; ev = "base-call-before-own-store";
                    } else if (!ancBefore && !ancAfter && polyBase && before == 0 && calledFromUnwind(f)) {
                        // weak alone (misfires on constructors whose base needs no call);
                        // require an EH unwind funclet caller as corroboration
                        kind = "destructor"; conf = "tentative"; ev = "own-store-before-base-call;unwind-caller";
                    } else {
                        rejected++;  // root class or mixed order: undecidable
                        continue;
                    }
                    out.printf("0x%08X\t%s\t%s\t%s\tstores-vtable-through-this;ancestor-chain-only;%s%n",
                        entry, cls, kind, conf, ev);
                    if (kind.equals("destructor")) { dtors++; continue; }
                    ctors++;
                }
            }
        }
        println("destructors=" + dtors + " constructors=" + ctors + " rejected=" + rejected);
    }
}
