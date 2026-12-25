# Analysis tool setup

How to load the target and its names into each tool. Everything produced here stays in the
private `<decomp-vault>` or the tool's own folder; none of it belongs in this repository.

Check the SHA-256 of the executable against `config/target.lock.json` first. Addresses are valid for that file only.

| Tool | Setup | Checked 2026-12-25 |
|---|---|---|
| zword | Copy the executable under its import root, then import the names from `symbols/` as an interop file. Its "wrong binary" refusal comes from 78 names stored mangled on one side; `--allow-other-binary` is safe once the hash matches. | 161,123 names |
| Ghidra 12.0 | `git lfs pull` the `.gzf` in the vault and import it into a new project with `analyzeHeadless`. Use `-noanalysis -readOnly` for scripts. | 315,545 functions, no difference from the saved inventory |
| x64dbg (x32dbg) | Write a JSON `db/SWGEmu.exe.dd32` with one label per name (`module` in lower case). | 47,356 labels; lookups resolve with the client paused at the system breakpoint |
| ImHex | No setup needed. | Starts; no pattern file written |

Notes

- Ghidra gives clearer pseudocode for functions with a frame pointer after indirect calls.
  zword is quicker for bytes, classes and single lookups.
- zword's function index misses functions reached only through a vtable. Pass `assume_entry`.
- The vault's `bin/` wrappers call launchers that are not in this repository, so they fail.
  Import the `.gzf` directly.
- x64dbg can only resolve labels while the module is loaded. Debug the copy in the workspace
  client folder; elsewhere the process exits at once because its DLLs are missing.
