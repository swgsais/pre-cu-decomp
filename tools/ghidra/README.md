# Ghidra scripts

Ghidra 12.0 PUBLIC. The project lives in the vault:
`<decomp-vault>/ghidra/projects/pre-cu-decomp-119-798`, program
`/SwgClient_r-0.0.119.798.exe`.

The stock `analyzeHeadless.bat` caps the heap at 2 GB, which stalls analysis
of this 18 MB `.text`. Use the vault launcher
`<decomp-vault>/bin/analyzeHeadless-big.bat`: same arguments, 48 GB heap.

| Script | Purpose | Output |
|---|---|---|
| `ExportFunctionInventory.java <out.tsv>` | Function list with size, convention, callers, name source | vault |
| `ApplyRepoSymbols.java <repo-root>` | Apply `symbols/functions.csv` and vtable labels as IMPORTED names; reset IMPORTED names the registry dropped | Ghidra DB |
| `DecompileAddressList.java <list.txt> <out-dir> [timeout]` | Decompile listed entries, one `.c` each | vault |
| `DecompileAll.java <out-dir> [timeout] [force]` | Decompile every function in parallel to `<VA high 16>/<VA>.c` plus `index.tsv`; resumable | vault |
| `ExportPackedProgram.java <out.gzf>` | Pack the analysed program into one portable `.gzf` (restore with `-import <gzf> -noanalysis`) | vault |
| `FindCtorsDtors.java <repo-root> <out.tsv>` | Constructor/destructor candidates from vtable stores and store order | vault |
| `StringAnchors.java <out.tsv>` | Functions referencing `Class::name` strings | vault |
| `InstallIdiomScan.java <repo-root> <out.tsv>` | `ExitChain::add`, `InstallTimer`, `X::remove` from install routines | vault |
| `ExportFunctionHashes.java <out.tsv>` | Address-independent per-function hash for cross-build matching | vault |
| `ExportCallGraph.java <out.tsv>` | Ordered direct callees per function, for cross-build propagation | vault |
| `ExportFunctionStrings.java <out.tsv>` | Every (function, string literal) reference pair | vault |
| `DiagnoseDecompile.java <VA> <out-dir>` | Retry a failing function under every decompiler style; dump disassembly with flow facts | vault |
| `RetypeAndDecompile.java <VA> <out.c> [<callee VA> \| "sig=<prototype>"]...` | Test signature hypotheses on one function (`-readOnly` to leave the database unchanged) | vault |
| `CreateStaticInitFunctions.java <table VA> <count> <report.tsv>` | Create the dynamic-initializer stubs and helpers reached only through the CRT table (`0x0184D000`, 26356 slots) | Ghidra DB + vault report |
| `TriageUncoveredRuns.java <runs.tsv> <report.tsv> [create]` | Classify code-section runs outside every function (EH handler stubs, pointer-only code, data, undefined); optionally create the referenced ones | Ghidra DB + vault report |
| `CreateOrphanFunctions.java <triage-report.tsv> <report.tsv> [minLength]` | Create functions in unreferenced code runs that decode cleanly to an exit (unused library code) | Ghidra DB + vault report |
| `CreateVtableSlotFunctions.java <repo-root> <report.tsv>` | Create functions at RTTI-verified vtable slot targets analysis missed | Ghidra DB + vault report |

Run against the saved program (no re-import, no re-analysis):

```bat
set V=<decomp-vault>
set R=<repo>
"%V%\bin\analyzeHeadless-big.bat" "%V%\ghidra\projects" pre-cu-decomp-119-798 ^
  -process SwgClient_r-0.0.119.798.exe -noanalysis ^
  -scriptPath "%R%\tools\ghidra" ^
  -postScript ApplyRepoSymbols.java "%R%" ^
  -postScript ExportFunctionInventory.java "%V%\raw-exports\function-inventory.tsv"
```

Add `-readOnly` for export-only runs. A CodeBrowser holding the project open
locks it, so close it before running headless.
