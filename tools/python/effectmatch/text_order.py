"""Order in which each rebuilt function names its texts, original against ours; lists the pairs where it differs. Needs $SWG_EXE."""
import os,re,capstone,pefile,bisect,csv,difflib,collections
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
O=pefile.PE(os.environ['SWG_EXE'],fast_load=True); D=pefile.PE('build/dt/dll/swgrecomp.dll',fast_load=True)
mo,mdl=O.get_memory_mapped_image(),D.get_memory_mapped_image(); bd=D.OPTIONAL_HEADER.ImageBase; rd,da=(D.sections[i].VirtualAddress for i in (1,2))
R=re.compile(r'0x[0-9a-f]{6,8}')
def text(m,base,a,lo):
    a-=base
    if not lo<=a<len(m): return None
    e=m.find(b'\0',a,a+120)
    if e-a<3: return None
    s=m[a:e]; return s if all(32<=c<127 or c in(9,10) for c in s) else None
def seq(m,base,lo,hi,data):
    out=[]
    for a,n,mn,op in md.disasm_lite(bytes(m[lo-base:hi-base]),lo):
        if mn=='int3' : break
        if mn in('push','mov','add','lea') and '0x' in op:
            for x in R.findall(op):
                s=text(m,base,int(x,16),data)
                if s and (not out or out[-1]!=s): out.append(s)
    return out
rows=[r for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')) if r[0].startswith('0x')]
nm={int(r[0],16):r[1] for r in rows}; starts=sorted(nm)
at={}; ad=[]
for l in open('build/dt/dll/swgrecomp.map',encoding='latin1'):
    q=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if q: at[q[1]]=int(q[2],16); ad.append(int(q[2],16))
ad=sorted(set(ad)); n=0; res=[]; two=[]
for l in open('build/hooks/pairs.txt'):
    v,s=l.split()[:2]; va=int(v,16)
    if s not in at: continue
    i=bisect.bisect_right(starts,va); end=min(starts[i] if i<len(starts) else va+64,va+0x8000)
    if end-va<60: continue
    a=seq(mo,0x400000,va,end,0x11dc000)
    if len(a)<2: continue
    lo=at[s]; hi=min(ad[bisect.bisect_right(ad,lo)],lo+0x10000); b=seq(mdl,bd,lo,hi,rd); n+=1
    noise=lambda t: t.startswith((b'Unable to find',b'basic_string',b'vector',b'%s',b'bad ')) 
    f=lambda q:list(dict.fromkeys(t for t in q if not noise(t)))
    ca,cb=set(a),set(b); a1=[t for t in f(a) if t in cb]; b1=[t for t in f(b) if t in ca]
    # texts that are the tail of another one are merged by one linker only
    if a1!=b1: res.append((va,nm[va],a1,b1))
    only=[t for t in f(a) if t not in cb and not any(t in u or u in t for u in cb)]; mine=[t for t in f(b) if t not in ca and not any(t in u or u in t for u in ca)]
    if only or mine: two.append((va,nm[va],only,mine))
print('compared',n,'order',len(res),'texts on one side',len(two))
for va,n_,x,y in res:
    k=next(i for i,(p,q) in enumerate(zip(x+[b''],y+[b''])) if p!=q); print('%08X'%va,n_[:52],len(x),k,[t[:22].decode() for t in x[k:k+3]],[t[:22].decode() for t in y[k:k+3]])
print('--- one side')
for va,n_,x,y in two: print('%08X'%va,n_[:46],[t[:30].decode() for t in x[:3]],[t[:30].decode() for t in y[:3]])
