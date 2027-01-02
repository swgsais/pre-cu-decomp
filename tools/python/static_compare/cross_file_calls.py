# calls our source makes to a normal (not inline) function of another source file, that the original's function does not make
# a compiler without link-time code generation cannot inline such a call, so each row is a wrong pair or a source difference
import os,struct,pickle,re,csv,sys,concurrent.futures as cf
import pefile,capstone
def defs(p):
    b=open(p,'rb').read(); out=[]
    if b[:4]==b'\0\0\xff\xff':
        ns,=struct.unpack_from('<I',b,44); psym,nsym=struct.unpack_from('<II',b,48); so=56; rs=20
    else:
        _,ns,_,psym,nsym,oh,_=struct.unpack_from('<HHIIIHH',b,0); so=20+oh; rs=18
    strt=psym+nsym*rs; sec={}; i=0; S=[]
    while i<nsym:
        o=psym+i*rs; nm=b[o:o+8]
        if nm[:4]==b'\0\0\0\0': q=strt+struct.unpack_from('<I',nm,4)[0]; nm=b[q:b.index(b'\0',q)]
        else: nm=nm.rstrip(b'\0')
        if rs==20: v,sn,ty,cl,na=struct.unpack_from('<IiHBB',b,o+8)
        else: v,sn,ty,cl,na=struct.unpack_from('<IhHBB',b,o+8)
        if cl==3 and na and v==0 and nm.startswith(b'.'):
            sel=b[o+rs+14]; sec[sn]=sel
        elif sn>0 and ty==0x20: S.append((nm.decode('latin1'),sn,cl))
        i+=1+na
    return [(n,sec.get(s,0),c) for n,s,c in S]
def work(ps): return [(p,defs(p)) for p in ps]
def calls(w):
    im=pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image(); md=capstone.Cs(3,4); md.skipdata=True; B=0x400000; out={}
    for a,n in w:
        s=set()
        for x,z,m,o in md.disasm_lite(bytes(im[a-B:a-B+n]),a):
            if m in('call','jmp','push','mov','lea') :
                for h in re.findall(r'0x([0-9a-f]{6,7})',o): s.add(int(h,16))
        out[a]=s
    return out
if __name__=='__main__':
    D='build/ob0'; F=[e.path for e in os.scandir(D) if e.name.endswith('.obj')]
    with cf.ProcessPoolExecutor(6) as ex:
        R=sum(ex.map(work,[F[i::48] for i in range(48)]),[])
        unit={}; many=set()
        for p,L in R:
            for n,sel,c in L:
                if sel in(0,1) and c==2:
                    if n in unit and unit[n]!=p: many.add(n)
                    unit[n]=p
        where={}
        for p,L in R:
            for n,sel,c in L: where.setdefault(n,set()).add(p)
        P={int(l.split()[0],16):l.split()[1] for l in open(sys.argv[1] if len(sys.argv)>1 else 'build/hooks/pairs.txt')}
        A={}
        for a,s in P.items(): A.setdefault(s,[]).append(a)
        sz={int(l.split(',')[0],16):int(l.split(',')[1]) for l in open('data/target/functions.csv').read().split('\n')[1:] if l}
        W=[(a,sz[a]) for a in P if sz.get(a)]
        O={}
        for r in ex.map(calls,[W[i::48] for i in range(48)]): O.update(r)
    C=pickle.load(open('build/calls_noinline.pkl','rb')); U={int(r[0],16):r[1] for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')) if r[0].startswith('0x')}
    # thunks: a jump-only function stands for its target
    rows=[]; seen=0
    for a,s in sorted(P.items()):
        if a not in O or s not in C: continue
        for c in sorted(set(C[s])):
            if c not in unit or c in many or c not in A: continue
            if unit[c] in where.get(s,()): continue
            seen+=1
            if not any(q in O[a] for q in A[c]): rows.append((a,s,c,A[c][0]))
    live={int(l.split()[0],16) for l in open('build/_livel.txt') if l.strip()}
    with open('build/cross_file_calls.txt','w') as f:
        for a,s,c,p in rows: print('%08X %s %s | not called: %08X %s'%(a,'L' if a in live else '-',U.get(a,'?')[:70],p,U.get(p,'?')[:70]),file=f)
    print('plain functions',len(unit),'calls checked',seen,'missing',len(rows),'callers',len({r[0] for r in rows}))
