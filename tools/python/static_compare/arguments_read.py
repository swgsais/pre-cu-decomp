# stack arguments that only one side reads, and functions that return "this" on one side only. python tools/python/static_compare/arguments_read.py EXE DLLBASE PAIRS
import sys,re,os,bisect,pefile,capstone
from capstone.x86 import *
from concurrent.futures import ProcessPoolExecutor
if len(sys.argv)>3: os.environ['F_EX'],os.environ['F_DB'],os.environ['F_PF']=sys.argv[1:4]
EX,DB,PF=os.environ['F_EX'],os.environ['F_DB'],os.environ['F_PF']
G={}
def load():
    at={}
    for l in open(DB+'.map',encoding='latin1'):
        m=re.match(r'\s*([0-9a-f]{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
        if m and m[1]=='0001': at.setdefault(m[2],int(m[3],16))
    G['at']=at
    for k,f in(('O',EX),('C',DB+'.dll')):
        p=pefile.PE(f,fast_load=True); G[k]=(p.OPTIONAL_HEADER.ImageBase,p.get_memory_mapped_image())
    md=capstone.Cs(3,4); md.detail=True; G['md']=md; G['ins']={}
    G['noret']={0x131EC55,at.get('__CxxThrowException@8',0)}
R32={X86_REG_EAX:'eax',X86_REG_ECX:'ecx',X86_REG_EDX:'edx',X86_REG_EBX:'ebx',X86_REG_ESI:'esi',X86_REG_EDI:'edi',X86_REG_EBP:'ebp',X86_REG_ESP:'esp'}
SUB={X86_REG_AL:'eax',X86_REG_AX:'eax',X86_REG_AH:'eax',X86_REG_CL:'ecx',X86_REG_CX:'ecx',X86_REG_CH:'ecx',X86_REG_DL:'edx',X86_REG_DX:'edx',X86_REG_DH:'edx',X86_REG_BL:'ebx',X86_REG_BX:'ebx',X86_REG_BH:'ebx',X86_REG_SI:'esi',X86_REG_DI:'edi'}
def get(side,a):
    c=G['ins']
    if (side,a) in c: return c[side,a]
    b,im=G[side]
    for x in G['md'].disasm(im[a-b:a-b+256],a):
        if (side,x.address) in c: break
        c[side,x.address]=x
    return c.get((side,a))
def table(side,x):
    b,im=G[side]; o=x.operands[0]; t=o.mem.disp-b; r=[]
    if not(0<t<len(im)): return r
    for i in range(400):
        v=int.from_bytes(im[t+4*i:t+4*i+4],'little')
        if not(x.address-0x8000<v<x.address+0x8000): break
        r.append(v)
    return r
PC={}
def pops(side,t):
    if (side,t) in PC: return PC[side,t]
    st=[t]; seen=set(); r=None
    while st and len(seen)<3000:
        a=st.pop()
        if a in seen: continue
        seen.add(a); x=get(side,a)
        if x is None: continue
        m=x.mnemonic
        if m=='ret': r=x.operands[0].imm if x.operands else 0; break
        if m=='jmp':
            o=x.operands[0]
            if o.type==X86_OP_IMM: st.append(o.imm)
            elif o.mem.index: st+=table(side,x)
            continue
        if m.startswith('j'): st.append(x.operands[0].imm)
        st.append(a+x.size)
    PC[side,t]=r; return r
# state: depth of esp below the entry value (None = unknown), ebp offset (None = no frame), places that hold this, written arguments
def walk(side,a):
    rd=set(); rets=set(); seen=set(); st=[(a,0,None,frozenset(['ecx']),frozenset(),None)]; full=True
    while st:
        s=st.pop()
        if s in seen: continue
        seen.add(s)
        if len(seen)>6000: full=False; break
        a,sp,bp,T,W,bx=s; x=get(side,a)
        if x is None: full=False; continue
        m=x.mnemonic; ops=x.operands; n=a+x.size
        def slot(o):
            if o.type!=X86_OP_MEM or o.mem.index: return None
            if o.mem.base==X86_REG_ESP and sp is not None: return o.mem.disp-sp
            if o.mem.base==X86_REG_EBP and bp is not None: return o.mem.disp+bp
            if o.mem.base==X86_REG_EBX and bx is not None: return o.mem.disp+bx
            return None
        for i,o in enumerate(ops):
            if o.type!=X86_OP_MEM: continue
            q=slot(o)
            if q is None and o.mem.index and ((o.mem.base==X86_REG_ESP and sp is not None) or (o.mem.base==X86_REG_EBP and bp is not None)):
                q=o.mem.disp-sp if o.mem.base==X86_REG_ESP else o.mem.disp+bp
            if q is None or q<4: continue
            q4=q&~3
            w= i==0 and (m in('mov','fstp','fst','fistp','fist') or m.startswith('set'))
            if w:
                for k in range((o.size+3)//4): W=W|{q4+4*k}
            elif q4 not in W:
                rd.add(q4)
                if o.size==8:
                    rd.add(q4+4)
        if m=='ret':
            rets.add('this' if 'eax' in T else 'maybe' if 'eax?' in T else 'other'); continue
        if m=='jmp':
            o=ops[0]
            if o.type==X86_OP_IMM: 
                t=o.imm
                if not(s[0]-0x20000<t<s[0]+0x20000) or (bp is None and sp==0): rets.add('tail'); continue
                st.append((t,sp,bp,T,W,bx)); continue
            if o.type==X86_OP_MEM and o.mem.index:
                for t in table(side,x): st.append((t,sp,bp,T,W,bx))
                continue
            rets.add('tail'); continue
        if m.startswith('j'):
            st.append((ops[0].imm,sp,bp,T,W,bx)); st.append((n,sp,bp,T,W,bx)); continue
        if m=='call':
            o=ops[0]
            if o.type==X86_OP_IMM and o.imm in G['noret']: continue
            T2=T-{'eax','ecx','edx','eax?'}
            if 'ecx' in T: T2=T2|{'eax?'}
            s2=None
            if sp is not None and o.type==X86_OP_IMM:
                k=pops(side,o.imm)
                if k is not None: s2=sp-k
            if s2 is None and bp is None: full=False
            st.append((n,s2,bp,T2,W,bx)); continue
        if m=='push': sp=sp+4 if sp is not None else None
        elif m=='pop':
            sp=sp-4 if sp is not None else None; r=R32.get(ops[0].reg) if ops[0].type==X86_OP_REG else None
            T=T-{r,(r or '')+'?'}
            if r=='ebp': bp=None
            if r=='ebx': bx=None
        elif m=='leave': sp=(-bp-0)*1-4 if bp is not None else None; bp=None; T=T-{'ebp'}
        elif m in('sub','add') and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_ESP:
            sp=(sp+(ops[1].imm if m=='sub' else -ops[1].imm)) if sp is not None and ops[1].type==X86_OP_IMM else None
        elif m=='mov' and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_EBP and ops[1].type==X86_OP_REG and ops[1].reg==X86_REG_ESP: bp=-sp if sp is not None else None; T=T-{'ebp'}
        elif m=='mov' and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_ESP: sp=-bp if ops[1].type==X86_OP_REG and ops[1].reg==X86_REG_EBP and bp is not None else None
        elif m=='mov' and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_EBX and ops[1].type==X86_OP_REG and ops[1].reg==X86_REG_ESP: bx=-sp if sp is not None else None; T=T-{'ebx'}
        elif m=='and' and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_ESP: sp=None
        elif ops:
            o=ops[0]
            if m=='mov' and len(ops)==2:
                o2=ops[1]; src=None
                if o2.type==X86_OP_REG: src=R32.get(o2.reg)
                elif o2.type==X86_OP_MEM:
                    q=slot(o2); src=q
                h=src in T; hq=src=='eax' and 'eax?' in T
                if o.type==X86_OP_REG:
                    r=R32.get(o.reg) or SUB.get(o.reg)
                    if r:
                        T=T-{r,r+'?'}
                        if h and R32.get(o.reg): T=T|{r}
                        if r=='ebp': bp=None
                        if r=='ebx': bx=None
                elif o.type==X86_OP_MEM:
                    q=slot(o)
                    if q is not None:
                        T=T-{q}
                        if h and q<0: T=T|{q}
            elif m=='xchg':
                for q in ops:
                    if q.type==X86_OP_REG: T=T-{R32.get(q.reg),(R32.get(q.reg) or '')+'?'}
            elif m not in('cmp','test','nop') and not m.startswith('f') and o.type==X86_OP_REG and o.access&2:
                r=R32.get(o.reg) or SUB.get(o.reg)
                T=T-{r,(r or '')+'?'}
                if r=='ebp': bp=None
                if r=='ebx': bx=None
            if m in('mul','div','idiv','cdq') or (m=='imul' and len(ops)==1): T=T-{'eax','edx','eax?'}
            if m.startswith('fnstsw'): T=T-{'eax','eax?'}
        elif m=='cdq': T=T-{'edx'}
        elif m.startswith('rep') or m.startswith('lods') or m.startswith('scas'): T=T-{'eax','ecx','esi','edi','eax?'}
        st.append((n,sp,bp,T,W,bx))
    return rd,rets,full
def one(C):
    if not G: load()
    R=[]
    for v,s in C:
        a=G['at'].get(s)
        if a is None: continue
        if len(G['ins'])>400000: G['ins'].clear()
        try: A=walk('O',int(v,16)); B=walk('C',a)
        except Exception as e: R.append((v,s,'ERR '+repr(e)[:80])); continue
        o=sorted(A[0]-B[0]); c=sorted(B[0]-A[0]); F='' if A[2] and B[2] else ' partly'
        if 'tail' in A[1]: c=[]
        if 'tail' in B[1]: o=[]
        if o or c: R.append((v,s,'ARG orig '+','.join('%X'%q for q in o)+' | ours '+','.join('%X'%q for q in c)+F))
        ra,rb=A[1],B[1]
        if ra and (ra=={'this'})!=(rb=={'this'}): R.append((v,s,'RET orig '+','.join(sorted(ra))+' | ours '+','.join(sorted(rb))+F))
    return R
if __name__=='__main__':
    live={l.strip().upper() for l in open('data/recomp/hook_allow.txt')}
    P=[(l[2:10],l[11:].strip()) for l in open(PF)]
    P=[p for p in P if p[0].upper() in live and (len(sys.argv)<5 or p[0] in sys.argv[4:])]; C=[P[i:i+200] for i in range(0,len(P),200)]
    if len(P)<50:
        for c in C:
            for r in one(c): print(r[0],r[2],r[1][:110])
    else:
        with ProcessPoolExecutor(5) as e:
            for r in e.map(one,C):
                for t in r: print(t[0],t[2],t[1][:150])
