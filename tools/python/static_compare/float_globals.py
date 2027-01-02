# values of float globals set by the original's straight-line start-up functions -> build/float_globals.tsv
import os,struct,pefile,capstone,math,csv
from capstone import x86
im=bytes(pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image()); B=0x400000
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
import re
fs=[int(r[0],16) for r in csv.reader(open('symbols/functions.csv')) if r[0].startswith('0x') and ('static_init' in r[1])]
RT={}; bad=0
def get(a,n):
    if a in RT and n==4: return RT[a]
    return struct.unpack('<f' if n==4 else '<d',im[a-B:a-B+n])[0]
def run(f):
    global bad
    st=[];reg={};W={}
    for x in md.disasm(im[f-B:f-B+600],f):
        op=x.mnemonic; o=x.operands
        def addr(k):
            m=o[k].mem
            return (m.disp&0xffffffff) if not m.base and not m.index else None
        if op=='ret': RT.update(W); return True
        if op=='nop': continue
        if op=='jmp' and o[0].type==x86.X86_OP_IMM: return run(o[0].imm&0xffffffff)
        try:
            if op in('fld','fild') :
                if o[0].type==x86.X86_OP_MEM:
                    a=addr(0)
                    if a is None: return False
                    st.append(W[a] if a in W else get(a,o[0].size) if op=='fld' else struct.unpack('<i',im[a-B:a-B+4])[0])
                else: st.append(st[-1-(o[0].reg-x86.X86_REG_ST0)])
            elif op=='fld1': st.append(1.0)
            elif op=='fldz': st.append(0.0)
            elif op=='fldpi': st.append(math.pi)
            elif op in('fst','fstp') and o[0].type==x86.X86_OP_MEM:
                a=addr(0)
                if a is None: return False
                W[a]=struct.unpack('<f',struct.pack('<f',st[-1]))[0] if o[0].size==4 else st[-1]
                if op=='fstp': st.pop()
            elif op in('fmul','fadd','fsub','fsubr','fdiv','fdivr') :
                if o[0].type==x86.X86_OP_MEM:
                    a=addr(0)
                    if a is None: return False
                    y=W[a] if a in W else get(a,o[0].size); q=st.pop()
                elif len(o)==2 and o[0].reg==x86.X86_REG_ST0 or len(o)==1:
                    y=st[-1-(o[-1].reg-x86.X86_REG_ST0)]; q=st.pop()
                else: return False
                st.append({'fmul':lambda:q*y,'fadd':lambda:q+y,'fsub':lambda:q-y,'fsubr':lambda:y-q,'fdiv':lambda:q/y,'fdivr':lambda:y/q}[op]())
            elif op=='fchs': st[-1]=-st[-1]
            elif op=='fabs': st[-1]=abs(st[-1])
            elif op=='fsqrt': st[-1]=math.sqrt(st[-1])
            elif op=='fcos': st[-1]=math.cos(st[-1])
            elif op=='fsin': st[-1]=math.sin(st[-1])
            elif op=='mov' and o[0].type==x86.X86_OP_REG and o[1].type==x86.X86_OP_IMM: reg[o[0].reg]=o[1].imm&0xffffffff
            elif op=='mov' and o[0].type==x86.X86_OP_REG and o[1].type==x86.X86_OP_MEM and addr(1): reg[o[0].reg]=struct.unpack('<I',im[addr(1)-B:addr(1)-B+4])[0]
            elif op=='mov' and o[0].type==x86.X86_OP_MEM and addr(0) and o[0].size==4:
                v=(o[1].imm&0xffffffff) if o[1].type==x86.X86_OP_IMM else reg[o[1].reg]
                W[addr(0)]=struct.unpack('<f',struct.pack('<I',v))[0]
            else: return False
        except (IndexError,KeyError,ZeroDivisionError,struct.error,OverflowError,ValueError): return False
    return False
n=sum(bool(run(f)) for f in fs); n=sum(bool(run(f)) for f in fs)
open('build/float_globals.tsv','w').writelines('%08X\t%r\n'%(a,v) for a,v in sorted(RT.items()))
print(len(fs),n,len(RT))
