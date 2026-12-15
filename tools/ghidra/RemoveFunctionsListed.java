// Remove the functions whose entry addresses are listed in a file.
// Usage: RemoveFunctionsListed.java <list.txt> <report.tsv>
//
// One hex address per line (# comments allowed). Used to undo a function
// creation pass that created functions the project does not treat as
// functions, for example `__ehhandler` stubs (`mov eax, offset FuncInfo;
// jmp ___CxxFrameHandler`, see docs/function-status.md). Only a function that
// starts exactly at a listed address is removed; the code stays disassembled.
// Report columns: va, result (removed | absent).
// @category PreCuDecomp

import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class RemoveFunctionsListed extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        int removed = 0, absent = 0;
        try (PrintWriter rep = new PrintWriter(args[1], StandardCharsets.UTF_8)) {
            rep.println("va\tresult");
            for (String l : Files.readAllLines(new File(args[0]).toPath(), StandardCharsets.UTF_8)) {
                l = l.trim();
                if (l.isEmpty() || l.startsWith("#")) continue;
                Address a = toAddr(Long.decode(l.startsWith("0x") ? l : "0x" + l));
                Function f = getFunctionAt(a);
                if (f == null) { absent++; rep.printf("%s\tabsent%n", a); continue; }
                removeFunction(f);
                removed++;
                rep.printf("%s\tremoved%n", a);
            }
        }
        println("listed functions removed=" + removed + " absent=" + absent);
    }
}
