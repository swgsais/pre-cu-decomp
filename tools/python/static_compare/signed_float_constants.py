# signed float constants per function, original against a rebuilt x87 DLL; functions only one side calls count as part of the caller
#   python tools/python/static_compare/signed_float_constants.py EXE DLL MAP PAIRS
import re,sys,os,struct,collections,concurrent.futures
sys.argv+=[]; exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'instruction_counts.py')).read().split("def scan(w,f):")[0].replace("KIND=sys.argv[5] if len(sys.argv)>5 else 'fcom'","KIND='fcom'"))
def starts(w):
    if 'st%d'%w in G: return G['st%d'%w]
    if w==0: s={int(l.split(',')[0],16) for l in open('data/target/functions.csv') if l.startswith('0x')}
    else:
        s=set()
        for l in open(sys.argv[3],encoding='latin1'):
            p=l.split()
            if len(p)>3 and re.match(r'0001:[0-9a-f]{8}$',p[0]) and 'f' in p[3:5]: s.add(int(p[2],16))
    G['st%d'%w]=s; return s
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
                a=int(m[2],16)-base; q=m[1]=='qword'
                im2=im
                if w==1 and 0x401000<=a+base<0x19BD000: im2,b0,_=G[0]; a=a+base-b0
                if 0<=a<len(im2)-8:
                    c=struct.unpack_from('<d' if q else '<f',im2,a)[0]
                    if c==c and 1e-9<abs(c)<1e12: S.add(float('%.5g'%c))
        elif o in('mov','push'):
            m=re.search(r'(?:^|, )dword ptr \[(0x[0-9a-f]+)\]$',x.op_str)
            if m and w==0 and 0x15DC000<=int(m[1],16)<0x184CB4E:
                c=struct.unpack_from('<f',im,int(m[1],16)-base)[0]
                if c==c and 1e-6<abs(c)<1e9: S.add(float('%.5g'%c))
            m=re.search(r'(?:^|, )(0x[0-9a-f]{7,8})$',x.op_str)
            if m:
                c=struct.unpack('<f',struct.pack('<I',int(m[1],16)))[0]; i=int(m[1],16)
                if 1e-6<abs(c)<1e9: S.add(float('%.5g'%c))
        if o in('call','jmp') and x.op_str.startswith('0x'):
            t=int(x.op_str,16)
            if o=='call' or not f<=t<f+16000 or t in ST and t!=f: K.append(t)
        if o[0]=='j' and x.op_str.startswith('0x') and f<=int(x.op_str,16)<f+16000 and int(x.op_str,16) not in ST: far=max(far,int(x.op_str,16))
        if o=='int3': break
        if (o.startswith('ret') or o=='jmp') and x.address>=far: break
    memo[f]=(S,K); return memo[f]
def total(w,f,d,seen):
    if f in seen or d<0: return set()
    n,K=scan(w,f); return n.union(*[total(w,k,d-1,seen|{f}) for k in K])
def one(L):
    if not G: load()
    R=[]
    for v,c,s in L:
        a,A=scan(0,v); b,B=scan(1,c)
        if not a and not b: continue
        b2=b.union(*[total(1,t,3,frozenset()) for t in B]); a2=a.union(*[total(0,t,3,frozenset()) for t in A])
        oa={x for x in a if x not in b2}; ob={x for x in b if x not in a2}
        if oa or ob: R.append((v,sorted(oa),sorted(ob),s+' ALL '+repr(sorted(a2|b2))))
    return R
if __name__=='__main__':
    load(); live={l.strip().upper() for l in open('build/_livel.txt')}; L=[]
    for l in open(PAIRS):
        v=int(l[2:10],16); s=l[11:].strip()
        if '%08X'%v in live and v in G['o2c']: L.append((v,min(G['o2c'][v]),s))
    P=[L[i::48] for i in range(48)]; R=[]
    with concurrent.futures.ProcessPoolExecutor(10) as ex:
        for r in ex.map(one,P): R+=r
    R.sort(); n=0
    for v,oa,ob,s in R:
        sg=[x for x in oa if -x in ob]; n+=bool(sg)
        print('%08X %s O %s C %s %s'%(v,'SIGN' if sg else '-',oa,ob,s))
    print(len(L),len(R),n,file=sys.stderr)
