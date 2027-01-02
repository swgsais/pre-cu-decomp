# integers that enter an x87 sum, comparison, remainder or conversion without being rounded to float first. EXE PAIRS
import re,sys,bisect,struct,concurrent.futures
import capstone,pefile
from capstone import x86
EXE,PAIRS=sys.argv[1:3]
pe=pefile.PE(EXE,fast_load=True); im=bytes(pe.get_memory_mapped_image()); B=0x400000
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
FMOD={0x131F4FA}; FTOL={0x131E27C}
NORET={0x131EC55}
def scan(f):
    seen=set(); todo=[(f,())]; R=set()
    while todo:
        a,st=todo.pop(); st=list(st)
        while a not in seen and 0x401000<=a<0x15DBC9D:
            seen.add(a)
            x=next(md.disasm(im[a-B:a-B+16],a),None)
            if x is None: break
            op=x.mnemonic; o=x.operands; nx=a+x.size
            def top(i): return st[-1-i] if len(st)>i else None
            def reg(k): return k.reg-x86.X86_REG_ST0
            if op=='fild': st.append(('i',o[0].size,a))
            elif op in('fld','fld1','fldz','fldpi') or op.startswith('fldl'):
                st.append(top(reg(o[0])) if o and o[0].type==x86.X86_OP_REG else None)
            elif op in('fstp','fistp'):
                if op=='fistp' and top(0) : R.add((top(0)[1],'fistp',top(0)[2]))
                if o and o[0].type==x86.X86_OP_REG and len(st)>reg(o[0]): st[-1-reg(o[0])]=st[-1]
                if st: st.pop()
            elif op=='fxch':
                i=reg(o[-1]) if o else 1
                if len(st)>i: st[-1],st[-1-i]=st[-1-i],st[-1]
            elif op in('fadd','fsub','fsubr','fcom','fcomp','fcompp','faddp','fsubp','fsubrp','fmul','fmulp','fdiv','fdivr','fdivp','fdivrp','fiadd','fisub','fisubr','fimul','fidiv','fidivr','ficom','ficomp','fucom','fucomp','fucompp'):
                add=op[1:4] in('add','sub','com','uco') or op[:5] in('fiadd','fisub','ficom')
                E=[]
                if op.startswith('fi') : E=[top(0),('i',o[0].size,a)]
                elif o and o[-1].type==x86.X86_OP_MEM: E=[top(0)]
                else:
                    i=max([reg(k) for k in o if k.type==x86.X86_OP_REG] or [1]); E=[top(0),top(i)]
                if add:
                    for e in E:
                        if e: R.add((e[1],op,a))
                if op.endswith('p') and op not in('fcomp','ficomp','fucomp'):
                    if op in('fcompp','fucompp'): st=st[:-2]
                    else:
                        i=reg(o[0]) if o else 1
                        if len(st)>i: st[-1-i]=None
                        if st: st.pop()
                elif op in('fcomp','ficomp','fucomp'):
                    if st: st.pop()
                elif op not in('fcom','ficom','fucom'):
                    d=reg(o[0]) if len(o)==2 else 0
                    if len(st)>d: st[-1-d]=None
            elif op in('fprem','fprem1'):
                for e in (top(0),top(1)):
                    if e: R.add((e[1],op,a))
                if st: st[-1]=None
            elif op in('fchs','fabs'): pass
            elif op[0]=='f' and op not in('fst','fnstsw','fnstcw','fldcw','fist','fwait','ftst','fxam'):
                if st: st[-1]=None
            if op=='ret' or op=='int3': break
            if op=='call':
                t=o[0].imm if o[0].type==x86.X86_OP_IMM else 0
                if t in FMOD:
                    for e in (top(0),top(1)):
                        if e: R.add((e[1],'fmod',a))
                    st=st[:-2]+[None]
                elif t in FTOL:
                    if top(0): R.add((top(0)[1],'ftol',a))
                    st=st[:-1]
                elif t in NORET: break
            elif op=='jmp':
                if o[0].type==x86.X86_OP_IMM: nx=o[0].imm
                elif o[0].type==x86.X86_OP_MEM and o[0].mem.disp>0x401000:
                    p=o[0].mem.disp
                    while True:
                        t=struct.unpack_from('<I',im,p-B)[0]
                        if not f<=t<f+0x8000: break
                        todo.append((t,tuple(st))); p+=4
                    break
                else: break
            elif op[0]=='j' and o[0].type==x86.X86_OP_IMM: todo.append((o[0].imm,tuple(st)))
            a=nx
    return R
def one(L): return [(v,sorted(scan(v)),s) for v,s in L]
if __name__=='__main__':
    from sh import sh
    L=[(int(l.split()[0],16),l.split()[1]) for l in open(PAIRS) if l.strip()]
    with concurrent.futures.ProcessPoolExecutor(12) as ex: R=sum(ex.map(one,[L[i::72] for i in range(72)]),[])
    R=[r for r in R if r[1]]; R.sort(); print(len(L),len(R))
    with open('build/integer_in_float.txt','w') as f:
        for v,q,s in R: f.write('%08X\t%s\t%s\n'%(v,' '.join('%d:%s:%X'%z for z in q[:12]),sh(s)[:120]))
