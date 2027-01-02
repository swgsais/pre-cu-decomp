# one function: string constructions in order, original | ours (build without inlining). EXE DLL MAP PAIRS VA...
import os
import sys,pickle
V=[int(x,16) for x in sys.argv[6:]]
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'built_texts_base.py')).read().split("\nif __name__=='__main__':")[0]
exec(src)
G0=pickle.load(open('build/calls_noinline.pkl','rb')); PN={int(l.split()[0],16):l.split()[1] for l in open(PAIRS) if len(l.split())>1}
def short(s):
    s=sh(s); return s[:46]
def olist(f):
    walk(0,f); im,base,hi,md,memo=G[0]; M=kinds(0); R=[]; seen=set(); todo=[f]; last8=False
    while todo:
        a=todo.pop()
        while a not in seen and base<=a<hi and len(seen)<8000:
            x=next(md.disasm(im[a-base:a-base+16],a,1),None)
            if x is None: break
            seen.add(a); op=x.mnemonic; o=x.operands
            if op.startswith('ret') or op in('int3','hlt'): break
            if op=='call' and o[0].type==x86.X86_OP_IMM:
                t=o[0].imm&0xffffffff
                if t in M: R.append((a,short(PN.get(t,'%X'%t))))
                elif t in(0x12EA770,0x409B90) and last8: R.append((a,'(inline construction)'))
            if op=='push': last8=o[0].type==x86.X86_OP_IMM and o[0].imm in(8,16)
            elif op=='call': last8=False
            if op[0]=='j':
                if o[0].type==x86.X86_OP_IMM:
                    t=o[0].imm&0xffffffff
                    if op=='jmp' and not f-0x2000<t<f+0x8000: break
                    todo.append(t)
                elif o[0].type==x86.X86_OP_MEM and o[0].mem.index and o[0].mem.scale==4 and not o[0].mem.base:
                    q=o[0].mem.disp&0xffffffff
                    for k in range(300):
                        d=struct.unpack('<I',im[q-base+4*k:q-base+4*k+4])[0]
                        if not f<=d<f+0x8000: break
                        todo.append(d)
                if op=='jmp': break
            a=x.address+x.size
    return sorted(R)
import itertools
def run(L): return ' ; '.join('%s%s'%(k,'' if n==1 else ' x%d'%n) for k,n in((k,len(list(g))) for k,g in itertools.groupby(L)))
for v in V:
    print('= %08X %s'%(v,sh(PN[v])[:70])); print('  O',run([s for _,s in olist(v)])[:700]); print('  C',run([short(x) for x in G0[PN[v]] if strctor(x)])[:900])
