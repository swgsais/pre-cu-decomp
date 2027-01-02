# rows of f412.txt: the check on one side, the use without a check on the other. usage: KINDS LO HI orig|ours [all]
import os
import sys,re
kinds,lo,hi,side=sys.argv[1],int(sys.argv[2]),int(sys.argv[3]),sys.argv[4]
V=set(x.upper().zfill(8) for x in sys.argv[5:])
sys.argv=['x',os.environ['SWG_EXE'],'build/recomp_stl/Release/swgrecomp.dll','build/recomp_stl/Release/swgrecomp.map','build/hooks/pairs.txt']
g={'__name__':'m'}; exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'null_checks.py')).read(),g)
from bisect import bisect
def sh(s):
    m=re.match(r'\?+([\w$?]+)@?([\w$?]*)',s); return ('<'+m[1]+'@'+m[2]+'>')[:44] if m else s[:40]
def ctx(w,f,a,pre,post):
    im,base,lo_,hi_=g['G'][w]; L=[]; x=f; n=0
    while x<a+60 and n<9000:
        i=next(g['md'].disasm(im[x-base:x-base+16],x),None)
        if i is None: x+=1; continue
        L.append(i); x+=i.size; n+=1
    k=[j for j,i in enumerate(L) if i.address==a]
    if not k: return '?'
    k=k[0]; o=[]
    for i in L[max(0,k-pre):k+post]:
        t=i.op_str.replace('dword ptr ','').replace(' ','')
        if i.mnemonic=='call' and i.operands[0].type==2: t=sh(g['name'][w].get(i.operands[0].imm&0xffffffff,t))
        elif i.mnemonic[0]=='j' and i.operands[0].type==2: t='+%X'%((i.operands[0].imm&0xffffffff)-f)
        o.append(('*' if i.address==a else '')+i.mnemonic[:5].replace('test','t').replace('call','C')+' '+t)
    return '; '.join(o)
n=0; at=g['at']
for l in open('build/null_checks.txt'):
    v,x,y,s=l.rstrip('\n').split('\t')
    if V and v not in V: continue
    if not V and (s.startswith('??$') or re.match(r'\?+[\w$]*@?\?\$',s) or '@_STL@' in s.split('@@')[0]): continue
    t=(x if side=='orig' else y)[5:].split()
    t=[k for k in t if k[0] in kinds and (V or k not in('F:0','F:4','F:8','F:C'))]
    if not t: continue
    n+=1
    if not V and not lo<=n<=hi: continue
    a,c=int(v,16),at[s]; A=g['walk'](0,a); B=g['walk'](1,c)
    print('=%d %s %s'%(n,v,sh(s)))
    own,oth,fo,ft,wo=(A,B,a,c,0) if side=='orig' else (B,A,c,a,1)
    for k in t[:4]:
        ok=[(q,p) for q,p in own[0].items() if ':'.join('%X'%z if isinstance(z,int) else str(z) for z in g['key'](q))==k]
        od=[(q,p) for q,p in oth[2].items() if ':'.join('%X'%z if isinstance(z,int) else str(z) for z in g['key'](q))==k]
        if ok: print('  %s CHECK %s'%(k[:30],ctx(wo,fo,ok[0][1],5,4)[:330]))
        if od: print('     USE   %s'%ctx(1-wo,ft,od[0][1],7,2)[:330])
