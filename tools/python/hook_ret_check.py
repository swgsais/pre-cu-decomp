#!/usr/bin/env python3
"""Static check: do hook replacements pop the same number of argument bytes?

Most client functions clean up their own arguments (`ret N`). When the rebuilt
function takes one argument more or fewer than the original, N differs and every
call moves the stack pointer. The client then crashes later, in unrelated code, with
an address on the stack. This compares the N values of the original and its hook.

  shifted    both return, with different N: wrong signature, must not be hooked
  different  one side has no plain return (tail jump) or returns in several ways
  same       same N

usage: hook_ret_check.py <target.exe> <swgrecomp.dll> <swgrecomp.map>
                         [--allow data/recomp/hook_allow.txt] [--out report.tsv]
"""
from capstone import x86 as X

from hook_vslot_check import run


def ret_pops(md, code, va):
    """Distinct `ret` operands, sorted."""
    out = set()
    for ins in md.disasm(code, va):
        if ins.id == X.X86_INS_INT3:
            break
        if ins.id == X.X86_INS_RET:
            out.add(ins.operands[0].imm if ins.operands else 0)
    return sorted(out)


if __name__ == '__main__':
    run(__doc__, ret_pops, 'pops')
