# Functions referenced only as data

Date: 2026-11-27

Reviewers found member-function callbacks that Ghidra never created:
9- to 16-byte bodies whose only reference is an immediate operand. Examples
are the `connect(..., &SwgCuiAuctionListBase::onRetrieveRequested)` member
pointers and the `ExitChain::add(remove)` arguments. The orphan pass misses
them because it handles only unreferenced runs of 16 bytes or more.

`tools/ghidra/CreateDataReferencedFunctions.java` takes every data reference
from an instruction inside a function to a `.text` address that lies in no
function. When the flow from that address decodes to a return or a jump, the
script creates a function there.

## A mistake, and how it was undone

The first run created 32,357 functions. Of those, 32,210 were `__ehhandler`
stubs (`mov eax, offset FuncInfo; jmp ___CxxFrameHandler`). Every C++ EH
prologue pushes such a stub's address, so each stub is data-referenced. The
project does not treat these stubs as functions (see
`docs/function-status.md`). `tools/ghidra/RemoveFunctionsListed.java` removed
exactly those 32,210, selected by the bytes `B8 imm32 E9 rel32`. The script
now skips that pattern.

## Result

147 functions remain, 100 of them non-trivial. They include:

- the callback family `SwgCuiAuctionListBase::on*` at 0x00E66370-0x00E663A0
- `SwgCuiSpaceGroupLaunch::onMemberAdded` / `onMemberRemoved` at 0x00DFFB40 /
  0x00DFFB50
- 72 static-object destructor thunks (`mov ecx, offset obj; jmp dtor`)

After the export refresh, Ghidra has 315,565 functions (157,509 non-trivial).
The new functions are unnamed for now; the next decompile and body review will
cover them.
