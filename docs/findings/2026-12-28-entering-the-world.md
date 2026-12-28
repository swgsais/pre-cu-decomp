# What a test inside the game world finds that the login test cannot

Date: 2026-12-28. Client: `SwgClient_r.exe` 0.0.119.798.

The login test stops at character creation. A new test enters the game world with a character on a local
test server. The original code gets in and shows the full display. With all rebuilt functions live, each
crash below came from an address or a pairing that every earlier check had accepted.

| Symptom | Cause | Check for the whole class |
| --- | --- | --- |
| Blank rows in the character and galaxy lists (`0x011438C0`) | The end address of a file-local table, one past its last element, was not redirected. Many object files hold a table with the same name. | `tools/python/hook_edge_list.py` now looks up the table by name and object file, and reports references it skips (now none). |
| Crash while the colour manager starts | A name table was bound 12 bytes too low, so another table overwrote it. | Of 7,060 bound variables, compare each one's size with the start of the next. Five were wrong. |
| Crash in the toolbar icons | `basic_string::erase(position, count)` was paired with `erase(first, last)` at `0x00424540`. | Compare stack bytes, frees, allocations and memory use of each pair in use. |
| Crash in the radar | Names of interface images were compared with `CompareStringOrdinal`, which works in upper case. The original calls `_wcsicmp`, which works in lower case. The underscore then sorts on the other side of the letters, and a map used by both versions is searched in the wrong order. | List system functions that only the rebuilt library imports. |
| Crash while saving chat tabs (`0x009CF3F0`) | `_Rb_tree::erase(iterator)` was paired with `erase(key)`. Both take four bytes. | All 17 pairs of `erase(key)` were wrong. The original function calls the rebalance helper directly, which only the iterator form does. |

Two faults did not crash. Every other part of the picture was identical to the original.

| Symptom | Cause | Check for the whole class |
| --- | --- | --- |
| The character is not drawn (`0x00768660`) | `Camera::computeRadiusInScreenSpace` ignores the result of its second projection. When that fails, the original reads an unset variable that shares its stack slot with the radius, so the object counts as large. Our compiler made the difference zero. | Variables passed to a call whose result is ignored: no other case found. |
| The radar background is teal (`0x0084A94F`) | `AlterResult::cms_alterNextFrame`, a constant 0, was bound to a variable that `Missile` computes at startup. The terrain update then returned a wrong time for its next update. The constant is used in 67 source files. | `tools/python/hook_start_value_check.py` compares the stored start values of all bound variables. This was the only wrong one. |

A picture of one fixed place in the world, compared area by area with the original's picture, found both.
Leaving out half of the suspected functions at a time led to the exact function in 8 to 11 runs.

Observed: the crash addresses, the instructions of the original functions, and the import lists.
Inferred: that no other pair of this kind is left. A comparison of the tree helpers reached by 7,166 pairs
in use found none, but a helper that differs only in how it reads its argument would not show there.

Off-screen test pictures now come from the client's own back buffer, copied just before it is presented.
Asking Windows for the picture of a window outside every screen returned black.

Result: with all 37,251 live functions the client enters the world and stays there for the 111 seconds of
the test. The picture is the same as the original's, apart from the idle movement of the character. The
test does not yet move the character or open windows.
