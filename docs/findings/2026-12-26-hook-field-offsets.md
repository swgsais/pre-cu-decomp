# Hooks that use the wrong field offsets (2026-12-26)

## First no-focus run

One run of `hook_login_gate.py --no-focus --advance --crash-oracle` with the 2,937-hook list,
after the `ShaderPrimitive` and `Appearance` fixes, against a local Core3.

| Check | Result |
|---|---|
| Focus | The client never became the foreground window (polled every 20 ms) |
| Window capture | Works off screen; the galaxy list is readable |
| Keys | Enter through shared memory selected the galaxy |
| Gate | **FAIL**: crash while avatar creation opened |

The unhooked client was not run as a control.

## The crash

Access violation at `0x00000061`. The call came from the replacement of
`CreatureObject::setScaleFactor` (`0x00434C40`), called by
`SwgCuiAvatarCreation::createPlayerModel` (`0x00BED140`).

Both sides call slot `+0x1C` of the member `m_scaleFactor`, so the vtable check passes them. The
target finds that member at `this+0x728`, the replacement at `this+0x960`. The replacement read
an unrelated field as a vtable pointer.

## The same check over every active hook

`tools/python/hook_field_check.py` compares the offsets used from `this` on both sides.

| Result | Hooks |
|---|---|
| Same offsets | 1,105 |
| Same number of offsets, different values | **690** |
| Different number of offsets | 430 |
| No offset seen | 706 |
| Not checked (address missing from the function table) | 3 |

The 690, in 271 classes or namespaces, are in `data/recomp/hook_field_shifted.tsv`. As with
the slot check a row is a lead, not proof. Copies of `this` kept on the stack are not followed.

## Likely cause

Observed: the most common difference is `+0xC` (161 hooks). `CuiMediator::m_previousMediator`
is at `0x18` in the target and `0x24` in the rebuild, and one `std::string` comes before it in the
header. The target uses STLport (`_STL::` names); the rebuild uses the current MSVC library.

Inferred: `std::string` is 12 bytes in STLport and 24 in the current library, so every class that
holds a string by value grows by `0xC` for each one, and the error passes to derived classes.
Other containers may add their own difference. Not every row has this cause: 23 hooks differ
by `-4` or `-8`.

A class with this fault cannot be hooked safely, however correct its source is. The earlier gate
passes did not show it, because they never reached the code.

## Next

1. Run the gate with both shifted lists passed to `--exclude-file`, with an unhooked control.
2. Build the DLL against STLport 4.5.3, or a container layer with the same layout, and rerun
   both checks. This is worth more than fixing classes one at a time.
3. Fix the headers that still differ after that.
4. `hook_allow.txt` is unchanged, because a change needs a gate pass.
