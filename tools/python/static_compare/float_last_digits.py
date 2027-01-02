# float constants that differ only in the last digits: original (with the values its start-up code stores, from build/glob.org) against a rebuilt x87 DLL
#   python tools/python/static_compare/float_last_digits.py EXE DLL MAP PAIRS
TOL=float(__import__('os').environ.get('TOL','2e-6'))
import re,sys,os,struct,collections,concurrent.futures
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'signed_float_constants.py')).read().split("\ndef scan(w,f):")[0])
def val(w,a,q):
    im,base,_=G[w]
    if w==1 and 0x401000<=a<0x19BD000: w=0; im,base,_=G[0]
    if w==0 and a>=0x184D000:
        if 'org' not in G: G['org']=open('build/glob.org','rb').read()
        im=G['org']; base=0x15DC000
    o=a-base
    if not 0<=o<len(im)-8: return None
    c=struct.unpack_from('<d' if q else '<f',im,o)[0]
    return c if c==c and 1e-9<abs(c)<1e12 else None
def scan(w,f):
    im,base,memo=G[w]
    if f in memo: return memo[f]
    S=set(); K=[]; far=f; ST=starts(w)
    for x in G['md'].disasm(im[f-base:f-base+16000],f):
        o=x.mnemonic
        if o=='fld1': S.add(1.0)
        if o[0]=='f' and not o.startswith(('fst','fist','fld1','fldz','fild','fi')):
            m=re.match(r'(dword|qword) ptr \[(0x[0-9a-f]+)\]$',x.op_str)
            if m:
                c=val(w,int(m[2],16),m[1]=='qword')
                if c is not None: S.add(c)
        elif o in('mov','push'):
            m=re.search(r'(?:^|, )dword ptr \[(0x[0-9a-f]+)\]$',x.op_str)
            if m:
                c=val(w,int(m[1],16),False)
                if c is not None and abs(c)>1e-6: S.add(c)
            m=re.search(r'(?:^|, )(0x[0-9a-f]{7,8})$',x.op_str)
            if m:
                c=struct.unpack('<f',struct.pack('<I',int(m[1],16)))[0]
                if 1e-6<abs(c)<1e9: S.add(c)
        if o in('call','jmp') and x.op_str.startswith('0x'):
            t=int(x.op_str,16)
            if o=='call' or not f<=t<f+16000 or t in ST and t!=f: K.append(t)
        if o[0]=='j' and x.op_str.startswith('0x') and f<=int(x.op_str,16)<f+16000 and int(x.op_str,16) not in ST: far=max(far,int(x.op_str,16))
        if o=='int3': break
        if (o.startswith('ret') or o=='jmp') and x.address>=far: break
    memo[f]=(S,K); return memo[f]
def one(L):
    if not G: load()
    R=[]
    for v,c,s in L:
        a,A=scan(0,v); b,B=scan(1,c)
        if not a and not b: continue
        b2=b.union(*[total(1,t,3,frozenset()) for t in B]); a2=a.union(*[total(0,t,3,frozenset()) for t in A])
        if os.environ.get('ONESIDE'):
            q=lambda X,Y:[x for x in sorted(X) if not any(abs(x-y)<=abs(x)*2e-5 for y in Y)]
            k=sorted(a2|b2); k=[x for x in k if 1e-5<abs(x)<1e6]
            def ex(x): return any(abs(y)>0 and any(abs(abs(x)-abs(z))<=abs(x)*3e-6 for z in (y*2,y/2,1/y,y*y)) for y in k if y!=x) or any(abs(abs(x)-abs(z))<=abs(x)*3e-6 for i,y in enumerate(k) if y!=x for w in k[i:] if w!=x for z in (y*w,y/w,w/y,y+w,y-w))
            o=[x for x in q(a,b2) if not ex(x)]; c_=[x for x in q(b,a2) if not ex(x)]
            if o or c_: R.append((v,' '.join('%.9g'%x for x in o),' '.join('%.9g'%x for x in c_),'-',s))
            continue
        for x in sorted(b-a2):
            n=[y for y in a2-b2 if y!=x and abs(y-x)<=abs(x)*TOL]
            if n: R.append((v,'%.9g'%min(n,key=lambda y:abs(y-x)),'%.9g'%x,'own' if set(n)&a else 'callee',s))
        for y in sorted(a-b2):
            n=[x for x in b2-a2 if y!=x and abs(y-x)<=abs(x)*TOL]
            if n and not set(n)&b: R.append((v,'%.9g'%y,'%.9g'%min(n,key=lambda x:abs(y-x)),'callee',s))
    return R
def total(w,f,d,seen):
    if f in seen or d<0: return set()
    n,K=scan(w,f); return n.union(*[total(w,k,d-1,seen|{f}) for k in K])
if __name__=='__main__':
    load(); live={l.strip().upper() for l in open('build/_livel.txt')}; L=[]
    for l in open(PAIRS):
        v=int(l[2:10],16); s=l[11:].strip()
        if '%08X'%v in live and v in G['o2c']: L.append((v,min(G['o2c'][v]),s))
    P=[L[i::48] for i in range(48)]; R=[]
    with concurrent.futures.ProcessPoolExecutor(8) as ex:
        for r in ex.map(one,P): R+=r
    R.sort()
    for v,a,b,w,s in R: print('%08X O %s C %s %s %s'%(v,a,b,w,s))
    print(len(L),len(R),file=sys.stderr)
