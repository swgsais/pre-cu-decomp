# the two code providers for tools/python/effect.py
import os
import sys,struct,pickle,capstone,re
sys.path.insert(0,'tools/python'); import effect as E
from capstone import x86 as X
md=capstone.Cs(3,4); md.detail=True
EXE=os.environ['SWG_EXE']
d=open(EXE,'rb').read(); pe=struct.unpack_from('<I',d,60)[0]; so=pe+24+struct.unpack_from('<H',d,pe+20)[0]
SEC=[struct.unpack_from('<IIII',d,so+40*i+8) for i in range(struct.unpack_from('<H',d,pe+6)[0])]
def rb(v,n):
    for vs,a,rs,o in SEC:
        if 0x400000+a<=v<0x400000+a+rs: return d[o+v-0x400000-a:o+v-0x400000-a+n]
    return b''
import difftest as D
NEWV={int(x,16) for x in re.split('[,]',D.NEW)}; DELV={int(x,16) for x in (D.DELETE+','+D.DELETE_NODE).split(',')}-{0x131DE49}
NEWS=set(D.OUR_NEW); DELS={x for x in D.OUR_DELETE+D.OUR_DELETE_NODE if 'atexit' not in x and 'onexit' not in x and 'Lock' not in x}
SYM={int(l.split()[0],16):l.split()[1] for l in open('build/hooks/pairs.txt')}   # known address -> symbol
if os.path.exists('build/possum.pkl'): SYM.update(pickle.load(open('build/possum.pkl','rb')))   # proposals of earlier passes
GL=dict(SYM)
for f in ('data/recomp/global_manual.tsv','data/recomp/global_map.tsv','data/recomp/vtable_map.tsv'):
    for l in open(f,encoding='utf-8'):
        c=l.rstrip('\r\n').split('\t')
        a=[x for x in c if re.fullmatch(r'0x[0-9A-Fa-f]{8}',x)]; b=[x for x in c if x[:1] in ('?','_')]
        if a and b: GL.setdefault(int(a[0],16),b[0])
# C functions of the runtime library: the caller removes the arguments; their bodies end in jump tables or loops
CDECL={int(l[:10],16) for l in open('symbols/functions.csv',encoding='utf-8') if ',library,crt,' in l and '::' not in l.split(',')[1] and '@' not in l.split(',')[1]}|{0x131D240}
KNOWN=set(GL.values()); OFSYM={s:v for v,s in SYM.items()}
PEER=[]   # the Ours object, once there is one
class Base:
    def __init__(self): self.ret={}; self.memo={}; self.small={}; self.busy=set()
    def pops(self,t):
        if t not in self.ret:
            self.ret[t]=None; seen=set(); todo=[t]; n=0; r=None
            while todo and r is None and n<3000:
                pc=todo.pop()
                while pc not in seen and n<3000:
                    seen.add(pc); n+=1
                    try: i,_=self.fetch(pc)
                    except E.Unknown: break
                    if i.mnemonic=='ret': r=i.operands[0].imm if i.operands else 0; break
                    if i.mnemonic[0]=='j' and i.operands[0].type==X.X86_OP_IMM:
                        q=self.target(pc,i)
                        if isinstance(q,tuple) and q[0]!=pc[0]: r=self.pops(q)
                        else: todo.append(q)
                    if i.mnemonic in('jmp','int3'): break
                    pc=pc+i.size if isinstance(pc,int) else (pc[0],pc[1]+i.size)
            if r is None: r=self.other(t)
            self.ret[t]=r
        return self.ret[t]
    def constant(self,a,size):
        if a[0]==0 and len(a[1])==1 and a[1][0][0][0]=='K': return a[1][0][0][1]
    def follow(self,t):
        if t not in self.small:
            if t in self.busy: return False
            self.busy.add(t); self.small[t]=False
            try: E.Machine(self,40,2).run(t); self.small[t]=True
            except (E.Unknown,KeyError,IndexError,RecursionError,TypeError): pass
            self.busy.discard(t)
        return self.small[t]
class Orig(Base):
    def __init__(self): super().__init__()
    def fetch(self,pc):
        if pc not in self.memo:
            i=next(md.disasm(rb(pc,16),pc),None)
            if i is None: raise E.Unknown('bytes')
            rel={}
            if i.mnemonic[0]=='f' and i.operands and i.operands[0].type==X.X86_OP_MEM and i.operands[0].size==4 and not i.operands[0].mem.base and not i.operands[0].mem.index:
                v=i.operands[0].mem.disp&0xffffffff
                if 0x15DC000<=v<0x184CB4D: rel['mem']=E.term(('K',struct.unpack('<I',rb(v,4))[0]))
            self.memo[pc]=(i,rel)
        return self.memo[pc]
    def other(self,t): return 0 if t in CDECL else None
    def address(self,v): return E.term(('G',GL.get(v,'?')))
    def target(self,pc,i): return i.operands[0].imm&0xffffffff
    def name(self,pc,i): t=self.target(pc,i); return 'NEW' if t in NEWV else 'DEL' if t in DELV else SYM.get(t,'?')
    # a matched function is only looked into when that works on both sides, so that both show the call or neither does
    def alone(self,t): return t not in NEWV and t not in DELV and super().follow(t)
    def follow(self,t): return self.alone(t) and (t not in SYM or not PEER or SYM[t] not in PEER[0].C or PEER[0].alone((SYM[t],0)))
    def special(self,pc,i): return 'skip' if i.operands[0].type==X.X86_OP_IMM and self.target(pc,i)==0x131DE49 else None
class Ours(Base):
    def __init__(self,C,G): super().__init__(); self.C=C; self.G=G; PEER[:]=[self]
    def sym(self,s,add):
        if s.startswith('__real@') and add==0: return E.term(('K',int(s[7:15],16)))
        return (add&0xffffffff,((('G',s if s in KNOWN else '?'),1),))
    def fetch(self,pc):
        if pc not in self.memo:
            if pc[0] not in self.C: raise E.Unknown('extern')
            code,R=self.C[pc[0]]; i=next(md.disasm(code[pc[1]:pc[1]+16],pc[1]),None)
            if i is None: raise E.Unknown('bytes')
            rel={}
            for q in range(pc[1],pc[1]+i.size):
                if q in R:
                    s,t=R[q]; ad=struct.unpack_from('<i',code,q)[0]
                    if t==0x14: rel['call']=s
                    elif i.disp_offset and q==pc[1]+i.disp_offset: rel['mem']=self.sym(s,ad)
                    else: rel['imm']=self.sym(s,ad)
            self.memo[pc]=(i,rel)
        return self.memo[pc]
    def address(self,v): return E.con(v)
    def target(self,pc,i):
        s=self.fetch(pc)[1].get('call')
        return (s,0) if s else (pc[0],i.operands[0].imm&0xffffffff)
    def alone(self,t): return t[0] in self.C and t[0] not in NEWS and t[0] not in DELS and super().follow(t)
    def follow(self,t): return self.alone(t) and (t[0] not in OFSYM or ORG.alone(OFSYM[t[0]]))
    def name(self,pc,i):
        s=self.fetch(pc)[1].get('call') or '?'; return 'NEW' if s in NEWS else 'DEL' if s in DELS else s if s in OFSYM else '?'
    def special(self,pc,i):
        s=self.fetch(pc)[1].get('call') or ''
        return 'prolog' if s.startswith('__EH_prolog3') else 'epilog' if s.startswith('__EH_epilog3') else 'skip' if s in('@__security_check_cookie@4','_atexit') else None
    def other(self,t):
        n=t[0]
        if n in OFSYM: return ORG.pops(OFSYM[n])
        m=re.match(r'[_@].*@(\d+)$',n)
        if m: return int(m[1])
        if n[0]=='_' or re.search(r'@@YA|@@SA|@@K?QAA',n): return 0
ORG=Orig()
noeax=E.usual
def rets(t):
    for x in t:
        if x[0]=='end': return x[1]
        if x[0]=='if': return rets(x[2])
def eff(code,a):
    try: return E.Machine(code,300,8).run(a)
    except E.Unknown as e: return 'U:'+str(e)
    except (KeyError,IndexError,RecursionError,TypeError) as e: return 'X:'+type(e).__name__+str(e)[:40]
