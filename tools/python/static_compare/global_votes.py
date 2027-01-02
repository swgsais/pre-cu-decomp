# which of our globals stands for which global of the original: votes of all pairs, rows for functions that disagree with the majority
import os,re,csv,sys,bisect,collections,concurrent.futures as cf
import pefile,capstone
DB,PF=sys.argv[1:3]
B=0x400000
def init():
    global eo,eb,base,md
    eo=bytes(pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image()); d=pefile.PE(os.environ['DB460']+'.dll',fast_load=True); base=d.OPTIONAL_HEADER.ImageBase; eb=bytes(d.get_memory_mapped_image()); md=capstone.Cs(3,4); md.skipdata=True
def glob(im,b,a,n,lo,hi):
    out=[]
    for x,z,m,o in md.disasm_lite(im[a-b:a-b+n],a):
        if m in('call','jmp') and '[' not in o: 
            if m=='jmp': continue
            continue
        for h in re.findall(r'0x([0-9a-f]{6,8})',o):
            v=int(h,16)
            if lo<=v<hi: out.append(v)
    return out
def go(w):
    r=[]
    for a,n,c,k in w: r.append((a,glob(eo,B,a,n,0x184D000,0x19BD000),glob(eb,base,c,k,base+int(os.environ['LO460']),base+int(os.environ['HI460']))))
    return r
if __name__=='__main__':
    os.environ['DB460']=DB; d=pefile.PE(DB+'.dll',fast_load=True); S=[s for s in d.sections if s.Name.startswith(b'.data')][0]
    os.environ['LO460']=str(S.VirtualAddress); os.environ['HI460']=str(S.VirtualAddress+S.Misc_VirtualSize); base0=d.OPTIONAL_HEADER.ImageBase
    M={}; at=[]; DS=[]
    for l in open(DB+'.map',encoding='latin1'):
        m=re.match(r'\s+([0-9a-f]{4}):([0-9a-f]{8})\s+(\S+)\s+([0-9a-f]{8})',l)
        if m:
            v=int(m[4],16); M.setdefault(m[3],v)
            if m[1]=='0001': at.append(v)
            else: DS.append((v,m[3]))
    at=sorted(set(at)); DS.sort(); dk=[x[0] for x in DS]
    sz={int(l.split(',')[0],16):int(l.split(',')[1]) for l in open('data/target/functions.csv').read().split('\n')[1:] if l}
    P={int(l.split()[0],16):l.split()[1] for l in open(PF)}; W=[]
    for a,s in P.items():
        if s in M and a in sz:
            i=bisect.bisect_right(at,M[s]); W.append((a,sz[a],M[s],min((at[i] if i<len(at) else M[s]+64)-M[s],0x6000)))
    with cf.ProcessPoolExecutor(6,initializer=init) as ex: R=sum(ex.map(go,[W[i::60] for i in range(60)]),[])
    def nm(v):
        i=bisect.bisect_right(dk,v)-1; return (DS[i][1],v-DS[i][0]) if i>=0 else ('?',0)
    V=collections.defaultdict(collections.Counter); use=[]
    for a,o,c in R:
        if not o: continue
        o2=list(dict.fromkeys(o)); c2=list(dict.fromkeys(nm(v) for v in c))
        if len(o2)==len(c2):
            for x,y in zip(o2,c2): V[x][y]+=1; use.append((a,x,y,len(o2)))
    U={int(r[0],16):r[1] for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')) if r[0].startswith('0x')}
    # names from the start-up functions
    I={}
    for a,n in U.items():
        m=re.match(r'(.*)::(static_init_body|static_dtor)$',n)
        if m and a in sz:
            g=re.findall(rb'(?:\xb9|\xc7\x05|\xa3|\x68)(....)',b'') 
            I.setdefault(m[1],[]).append(a)
    init_names=collections.defaultdict(set)
    os.environ['SWG_EXE']; init_()if False else None
    eo0=bytes(pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image()); md0=capstone.Cs(3,4); md0.skipdata=True
    for n,L in I.items():
        for a in L:
            for x,z,m,o in md0.disasm_lite(eo0[a-B:a-B+sz[a]],a):
                if m=='mov' and o.startswith('ecx, 0x'):
                    v=int(o[5:],16)
                    if 0x184D000<=v<0x19BD000: init_names[v].add(n)
    f=open('build/global_votes.txt','w'); k=0
    for a,x,y,n in sorted(use):
        top,c=V[x].most_common(1)[0]
        bad=None
        if y!=top and V[x][y]<c: bad='majority %s+%d (%d of %d)'%(top[0][:70],top[1],c,sum(V[x].values()))
        nn=init_names.get(x)
        if nn and y[1]==0:
            last={q.split('::')[-1] for q in nn}
            idn=re.match(r'\?+(\w+)@',y[0])
            if idn and idn[1] not in last and not any(l in y[0] for l in last): bad='start-up name '+'/'.join(sorted(nn))[:90]
        if bad: k+=1; print('%08X n%d %s | %08X is %s+%d | %s'%(a,n,U.get(a,'?')[:60],x,y[0][:70],y[1],bad),file=f)
    print('functions with equal counts',len({u[0] for u in use}),'of',sum(1 for r in R if r[1]),'rows',k)
