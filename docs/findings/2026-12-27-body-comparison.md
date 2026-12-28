# Comparing whole function bodies between the rebuilt and the original client

Date: 2026-12-27. Target: `SwgClient_r.exe` 0.0.119.798 (SHA-256 in `data/target`).

The login gate only reaches character creation. These static comparisons find differences in code that
no test runs. Both sides are disassembled and calls are followed, so that inlining does not matter.

| Tool | Compares |
| --- | --- |
| `tools/python/hook_callee_deep.py` | which functions are reached |
| `tools/python/hook_vslot_deep.py` | class and slot of each virtual call |
| `tools/python/hook_vtable_store_check.py` | the vtable a constructor or destructor stores |
| `tools/python/hook_data_deep.py` | texts, numbers, decimals and variables |
| `tools/python/hook_switch_check.py` | which argument values take a path of their own |
| `tools/python/hook_callcount_check.py` | how often a helper is called |
| `tools/python/hook_threshold_check.py` | the limits that values are compared with |
| `tools/python/hook_start_value_check.py` | the stored start value of each bound variable |

Observed results that changed source files in round 40: about 35 wrong callees in 33 files, wrong
virtual calls in 21 files, and three destructors paired with the wrong function.

Limits: a different count or number is only a lead. Merged tails, folded constants and helpers without
a pair cause most of them. Each correction was read side by side with the original instructions.
