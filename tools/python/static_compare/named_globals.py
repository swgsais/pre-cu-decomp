# named globals (names from the start-up functions) used by the original's function but not by ours, and the other way round
import os
import sys
args=sys.argv[1:]; s=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'global_votes.py')).read(); i=s.index("if __name__"); exec(s[:i])
def sym2name(n):
    m=re.match(r'\?(\w+)@((?:[\w?]+@)*)@[0-4]',n)
    if m and '?' not in m[2].replace('?A0x',''):
        q=[x for x in m[2].split('@') if x and not x.startswith('?A0x')]; return '::'.join(q[::-1]+[m[1]])
    m=re.match(r'\?(\w+)@\?\w+\?\?(\w+)@((?:\w+@)*)@',n)
    if m: return '::'.join([x for x in m[3].split('@') if x][::-1]+[m[2],m[1]])
    return None
if __name__=='__main__':
    os.environ['DB460']=DB; d=pefile.PE(DB+'.dll',fast_load=True); S=[s for s in d.sections if s.Name.startswith(b'.data')][0]
    os.environ['LO460']=str(S.VirtualAddress); os.environ['HI460']=str(S.VirtualAddress+S.Misc_VirtualSize)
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
            i=bisect.bisect_right(at,M[s]); W.append((a,sz[a],M[s],min((at[i] if i<len(at) else M[s]+64)-M[s],0x8000)))
    U={int(r[0],16):r[1] for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')) if r[0].startswith('0x')}
    eo0=bytes(pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image()); md0=capstone.Cs(3,4); md0.skipdata=True
    G={}; cnt=collections.defaultdict(set)
    for a,n in U.items():
        m=re.match(r'(.*)::(static_init_body|static_dtor)$',n)
        if m and a in sz:
            for x,z,mm,o in md0.disasm_lite(eo0[a-B:a-B+sz[a]],a):
                if mm=='mov' and o.startswith('ecx, 0x'):
                    v=int(o[5:],16)
                    if 0x184D000<=v<0x19BD000: cnt[v].add(m[1])
    one=collections.defaultdict(set)
    for v,s in cnt.items():
        if len(s)==1: n=next(iter(s)); G[v]=n; one[n].add(v)
    amb={n for n,s in one.items() if len(s)>1}
    with cf.ProcessPoolExecutor(6,initializer=init) as ex: R=sum(ex.map(go,[W[i::60] for i in range(60)]),[])
    ours={}; 
    def nm(v):
        i=bisect.bisect_right(dk,v)-1
        if i<0: return None
        n=DS[i][1]
        if n not in ours: ours[n]=sym2name(n)
        return ours[n]
    allours={sym2name(x[1]) for x in DS}-{None}
    def gn(v):
        i=bisect.bisect_right(gk,v)-1
        return G[gk[i]] if i>=0 and v==gk[i] else None
    known={n for n in G.values() if n in allours}; gk=sorted(G)
    f=open('build/named_globals.txt','w'); k=k2=0
    for a,o,c in sorted(R):
        x={gn(v) for v in o}&known; y={nm(v) for v in c}&known
        for n in sorted(x-y): k+=1; print('%08X %s | only original: %s'%(a,U.get(a,'?')[:80],n),file=f)
        for n in sorted(y-x): k2+=1; print('%08X %s | only ours: %s'%(a,U.get(a,'?')[:80],n),file=f)
    print('names',len(G),'known both',len(known),'not in ours',len({n for n in G.values() if n not in allours}),'rows only original',k,'only ours',k2)
    open('build/global_votes_names.txt','w').write('\n'.join(sorted({n for n in G.values() if n not in allours})))
