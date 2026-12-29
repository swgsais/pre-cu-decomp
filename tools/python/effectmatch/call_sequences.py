# every call in code order, with repeats, and the calls of the exception clean-up blocks in state order.
# ours from build/obd -> build/seq_ours.pkl {symbol: (calls, cleanup calls)}
# original            -> build/seq_orig.pkl {address: (calls, cleanup calls)}
import sys,os,struct,glob,pickle,re,bisect,csv,collections
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0,'tools/python')
def ours(fs):
    import hook_safety as H
    out={}
    for f in fs:
        b=open(f,'rb').read(); p=H.parse_obj(b)
        if not p: continue
        _,syms=p; ns=struct.unpack_from('<H',b,2)[0]; op=struct.unpack_from('<H',b,16)[0]; st=struct.unpack_from('<I',b,8)[0]
        raw=[struct.unpack_from('<8sIIIIIIHHI',b,20+op+i*40) for i in range(ns)]
        def calls(k):
            rl,nr=raw[k-1][5],raw[k-1][7]; q=[]
            for r in range(nr):
                o,x,ty=struct.unpack_from('<IIH',b,rl+r*10)
                if ty==0x14 and syms[x] and syms[x][4]==2: q.append((o,syms[x][0]))
            return [n for _,n in sorted(q) if not n.startswith('___') and 'CxxFrameHandler' not in n and 'security' not in n and 'RTC' not in n]
        owner={}; assoc={}
        for i,s in enumerate(syms):
            if not s: continue
            n,v,k,t,c=s
            if k<=0: continue
            if c==2 and raw[k-1][9]&0x20 and v==0: owner.setdefault(k,n)
            if c==3 and i+1<len(syms) and syms[i+1] is None and raw[k-1][0].startswith(b'.text$x'):
                num,sel=struct.unpack_from('<HB',b,st+(i+1)*18+12)
                if sel==5: assoc[k]=num
        eh={}
        for k,a in assoc.items():
            if a in owner: eh.setdefault(owner[a],calls(k))
        for k,n in owner.items():
            if n not in out and not raw[k-1][0].startswith(b'.text$x'): out[n]=(calls(k),eh.get(n,[]))
    return out
def original():
    import effect_code as F
    V=sorted(int(r['va'],16) for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))); SV=set(V)
    vs,a,rs,o=F.SEC[0]; t=F.d[o:o+rs]; base=0x400000+a
    def u(v): b=F.rb(v,4); return struct.unpack('<I',b)[0] if len(b)==4 else 0
    H=collections.defaultdict(list)
    for m in re.finditer(rb'(?=\x68(....))',t,re.S):
        h=struct.unpack('<I',m[1])[0]
        if base<=h<base+rs and t[h-base]==0xB8 and t[h-base+5]==0xE9:
            i=u(h+1)
            if u(i)==0x19930520: H[V[bisect.bisect(V,base+m.start())-1]].append(i)
    out={}
    for n,v in enumerate(V):
        end=V[n+1] if n+1<len(V) else v+0x1000; L=[]
        for i in F.md.disasm(F.rb(v,min(end-v,0x20000)),v):
            if i.mnemonic=='int3': break
            if i.mnemonic in('call','jmp') and i.operands[0].type==F.X.X86_OP_IMM:
                q=i.operands[0].imm&0xffffffff
                if q in SV and (i.mnemonic=='call' or not v<=q<end): L.append(q)
        C=[]
        for i in H.get(v,()):
            k,mp=u(i+4),u(i+8)
            for j in range(min(k,4000)):
                pc=u(mp+8*j+4)
                if not pc: continue
                for _ in range(24):
                    ins,_r=F.ORG.fetch(pc)
                    if ins.mnemonic in('call','jmp') and ins.operands[0].type==F.X.X86_OP_IMM:
                        q=F.ORG.target(pc,ins)
                        if q in SV: C.append(q)
                    if ins.mnemonic in('ret','jmp'): break
                    pc+=ins.size
        if L or C: out[v]=(L,C)
    return out
if __name__=='__main__':
    sys.path.insert(0,'tools/python/effectmatch')
    F_=sorted(glob.glob('build/obd/*.obj')); G={}
    with ProcessPoolExecutor(14) as X:
        fo=X.submit(original)
        for d in X.map(ours,[F_[i::48] for i in range(48)]):
            for k,v in d.items(): G.setdefault(k,v)
        O=fo.result()
    pickle.dump(G,open('build/seq_ours.pkl','wb')); pickle.dump(O,open('build/seq_orig.pkl','wb'))
    print('ours',len(G),sum(len(a) for a,_ in G.values()),sum(len(b) for _,b in G.values()),'original',len(O),sum(len(a) for a,_ in O.values()),sum(len(b) for _,b in O.values()))
