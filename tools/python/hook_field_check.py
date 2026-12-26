#!/usr/bin/env python3
"""Static check: do hook replacements use the same field offsets of `this` as the target?

A reconstructed class of a different size, or with members in another order, makes the
replacement read and write the wrong field of an object the original client created.

Follows ECX (the `this` pointer of a member function) through register copies and constant
adds, and collects the offsets used from it. Copies kept on the stack are not followed, so
`none` is not proof that no field is used. Free functions can give stray rows.

  same       same set of offsets
  shifted    same number of offsets, different values: likely layout fault
  different  different number of offsets (inlining and compiler differences; a weak lead)
  none       no field offset seen on either side

usage: hook_field_check.py <target.exe> <swgrecomp.dll> <swgrecomp.map>
                           [--allow data/recomp/hook_allow.txt] [--out report.tsv]
"""
from capstone import x86 as X

from hook_vslot_check import VOLATILE, run


def field_offsets(md, code, va):
    seen, this = set(), {X.X86_REG_ECX: 0}
    for ins in md.disasm(code, va):
        if ins.id == X.X86_INS_INT3:
            break
        ops = ins.operands
        for o in ops:
            if o.type == X.X86_OP_MEM and o.mem.base in this and not o.mem.index:
                seen.add(this[o.mem.base] + o.mem.disp)
        if ins.id == X.X86_INS_CALL:
            for r in VOLATILE:
                this.pop(r, None)
            continue
        new = None
        if len(ops) == 2 and ops[0].type == X.X86_OP_REG:
            if ins.id == X.X86_INS_MOV and ops[1].type == X.X86_OP_REG and ops[1].reg in this:
                new = this[ops[1].reg]
            elif ins.id == X.X86_INS_LEA and ops[1].mem.base in this and not ops[1].mem.index:
                new = this[ops[1].mem.base] + ops[1].mem.disp
            elif ins.id == X.X86_INS_ADD and ops[1].type == X.X86_OP_IMM and ops[0].reg in this:
                new = this[ops[0].reg] + ops[1].imm
        for r in ins.regs_access()[1]:
            this.pop(r, None)
        if new is not None:
            this[ops[0].reg] = new
    return sorted(o for o in seen if 0 < o < 0x10000)


if __name__ == '__main__':
    run(__doc__, field_offsets, 'offsets')
