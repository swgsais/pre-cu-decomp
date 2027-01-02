# virtual base tables stored by both sides: their contents must agree
import os,re,sys
W=sys.argv[1:]
sys.argv=['x',os.environ['SWG_EXE'],'build/recomp_stl/Release/swgrecomp.dll','build/recomp_stl/Release/swgrecomp.map','build/hooks/pairs.txt']
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'constants.py')).read().split("if __name__")[0])
at={}; vb={}
for l in open(MAP,encoding='latin1'):
    m=re.match(r'\s*000[12]:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m:
        at.setdefault(m[1],int(m[2],16))
        if m[1].startswith('??_8'): vb[int(m[2],16)]=m[1]
def stores(which,a):
    nums(which,a) if which not in G else 0; im,base,hi,starts,memo,md=G[which]; i=bisect.bisect_right(starts,a); end=min(starts[i],a+12000); out=[]; top=base+len(im)
    for x in md.disasm(im[a-base:end-base],a):
        if x.mnemonic=='mov' and len(x.operands)==2 and x.operands[0].type==x86.X86_OP_MEM and x.operands[1].type==x86.X86_OP_IMM:
            v=x.operands[1].imm&0xffffffff
            if hi<=v<top:
                p,q=struct.unpack('<ii',im[v-base:v-base+8])
                if -64<=p<=0 and 0<q<0x2000: out.append((p,q))
    return out
L=[l.split()[:2] for l in open(PAIRS)]; live={l.strip().upper() for l in open('build/_livel.txt')}
n=0
for v,s in L:
    if s not in at: continue
    a=int(v,16)
    if 'all' not in W and not ('stream' in s or 'ios' in s): 
        continue
    o=stores(0,a); c=stores(1,at[s])
    if o or c:
        n+=1; print(v,'live' if v[2:].upper() in live else '-','SAME' if o==c else 'DIFF',o,c,sh(s)[:90])
print(n)
