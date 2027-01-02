# constant arguments of every direct call: (callee, constants) in the original against our copy.
# usage: call_constants.py EXE DLL MAP PAIRS > out
import sys,re,struct,collections,ctypes,bisect,pickle
import capstone,pefile
from concurrent.futures import ProcessPoolExecutor
exe,dll,mp,pairs=sys.argv[1:5]
G={}
def undec(n):
    b=ctypes.create_string_buffer(8192); ctypes.windll.dbghelp.UnDecorateSymbolName(n.encode('latin-1'),b,8192,0); return b.value.decode('latin-1')
def split(text):
    out,d,cur=[],0,''
    for ch in text:
        d+=(ch in '<(')-(ch in '>)')
        if ch==',' and d==0: out.append(cur.strip()); cur=''
        else: cur+=ch
    return out+[cur.strip()] if cur.strip() else out
def kind(t):
    if t.endswith(('*','&','* const')) or '(__' in t or '(*' in t: return 1,'p'
    t=t.replace('const','').strip()
    if t in('bool','char','signed char','unsigned char'): return 1,'b'
    if t in('short','unsigned short','wchar_t','char16_t'): return 1,'w'
    if t=='double': return 2,'d'
    if t in('__int64','unsigned __int64'): return 2,'q'
    if t in('int','unsigned int','long','unsigned long') or t.startswith('enum '): return 1,'i'
    if t=='float': return 1,'f'
    return None
def sig(s):
    """list of kinds per stack word, or None; a result by value adds one word"""
    u=undec(s)
    m=re.match(r'^(.*?)\((.*)\)[^()]*$',u)
    if not m: return None
    # parameter list = last balanced parenthesis
    i=u.rfind(')'); d=0; j=i
    while j>=0:
        d+=(u[j]==')')-(u[j]=='(')
        if d==0: break
        j-=1
    args=split(u[j+1:i]); head=u[:j]
    w=[]
    h=re.sub(r'^(public|private|protected): ','',head); h=re.sub(r'^(static|virtual) ','',h)
    r=re.split(r' __(cdecl|thiscall|stdcall) ',h)[0] if ' __' in h else ''
    if r and r!='void' and not s.startswith(('??0','??1')) and kind(r) is None: w.append('p')
    if args==['void']: args=[]
    for a in args:
        if a=='...': w.append('...'); break
        k=kind(a)
        if not k: w.append('?stop'); break
        w+= [k[1]]*k[0]
    return w
class Side:
    def __init__(s,path):
        pe=pefile.PE(path,fast_load=True); s.b=pe.OPTIONAL_HEADER.ImageBase; s.im=pe.get_memory_mapped_image(); s.hi=s.b+len(s.im)
        t=pe.sections[0]; s.t0=s.b+t.VirtualAddress; s.t1=s.t0+t.Misc_VirtualSize; s.ret={}; s.md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
    def d4(s,a): return struct.unpack_from('<I',s.im,a-s.b)[0] if s.b<=a<s.hi-4 else None
    def body(s,f,lim=60000):
        seen={}; todo=[f]; lab=set()
        while todo:
            a=todo.pop()
            while a not in seen and s.t0<=a<s.t1 and len(seen)<lim:
                i=next(s.md.disasm(s.im[a-s.b:a-s.b+16],a),None)
                if not i: break
                seen[a]=(i.mnemonic,i.op_str,i.size); m=i.mnemonic; o=i.op_str
                if m=='ret' or m=='int3': break
                if m[0]=='j':
                    if o.startswith('0x'):
                        t=int(o,16)
                        if m=='jmp' and (t<f or t>f+lim*4): break
                        lab.add(t); todo.append(t)
                        if m=='jmp': break
                    else:
                        q=re.search(r'\*4 \+ (0x[0-9a-f]+)\]',o)
                        if q:
                            T=int(q.group(1),16)
                            for k in range(600):
                                v=s.d4(T+4*k)
                                if v is None or not(f-0x4000<=v<f+0x10000) or not(s.t0<=v<s.t1): break
                                lab.add(v); todo.append(v)
                        break
                a+=i.size
        return seen,lab
    def pop(s,f):
        if f in s.ret: return s.ret[f]
        b,_=s.body(f,4000); r=0
        for a,(m,o,_z) in b.items():
            if m=='ret': r=int(o,0)//4 if o else 0; break
        else:
            r=None
        s.ret[f]=r; return r
    def val(s,v):
        if v is None: return None
        if s.b+0x1000<=v<s.hi:
            if s.t0<=v<s.t1: return ('code',v)
            z=s.im[v-s.b:v-s.b+400]; e=z.find(b'\0')
            if e==0:
                return ('addr',v)
            if e>0 and all(32<=c<127 or c in(9,10,13) for c in z[:e]): return ('s',z[:e].decode('latin-1'),v)
            return ('addr',v)
        return v
NUM=re.compile(r'^-?(0x[0-9a-f]+|\d+)$')
def step(S,i,st,rg,xm,fp,name,out,a):
    """one instruction on the abstract state; the lists are changed in place"""
    m,o,z=i
    def gv(o):
        if NUM.match(o): return int(o,0)&0xffffffff
        return rg.get(o)
    p=[x.strip() for x in o.split(',')] if o else []
    if m=='push':
        st.append(gv(o))
    elif m=='pop':
        if st: st.pop()
        rg.pop(o,None)
    elif m in('add','sub') and p[0]=='esp' and NUM.match(p[1]):
        n=int(p[1],0)
        if n>=0x80000000: n-=1<<32
        if m=='sub': n=-n
        n//=4
        if n>0: del st[max(0,len(st)-n):]
        elif n>-64: st+=[None]*(-n)
        else: del st[:]
    elif m=='mov' and p[0]=='esp': del st[:]
    elif m=='call':
        t=int(o,16) if o.startswith('0x') else None
        if t is not None:
            if S.im[t-S.b]==0xe9 and S is G.get('C'): t=t+5+struct.unpack_from('<i',S.im,t-S.b+1)[0]
            out.append((a,t,name.get(t),tuple(reversed(st[-12:]))))
            r=S.pop(t)
            if r is None: del st[:]
            elif r: del st[max(0,len(st)-r):]
        else: del st[:]
        for r in('eax','ecx','edx'): rg.pop(r,None)
        xm.clear(); del fp[:]
    elif m in('mov','movss','movsd','fstp','fst') and re.match(r'^(dword|qword) ptr \[esp( \+ (0x[0-9a-f]+|\d+))?\]$',p[0]):
        q=re.search(r'\+ (\S+)\]',p[0]); n=int(q.group(1),0)//4 if q else 0
        if m=='mov': v=[gv(p[1])]
        elif m=='movss': v=[xm.get(p[1],[None])[0]]
        elif m=='movsd': v=(xm.get(p[1]) or [None,None]); v=v if len(v)==2 else [None,None]
        else:
            x=fp[-1] if fp else None
            if p[0].startswith('qword'): v=list(struct.unpack('<II',struct.pack('<d',x))) if x is not None else [None,None]
            else:
                try: v=[struct.unpack('<I',struct.pack('<f',x))[0]] if x is not None else [None]
                except OverflowError: v=[None]
            if m=='fstp' and fp: fp.pop()
        for k,x in enumerate(v):
            if n+k<len(st): st[len(st)-1-n-k]=x
    elif m=='xor' and p[0]==p[1]: rg[p[0]]=0
    elif m=='xorps' and p[0]==p[1]: xm[p[0]]=[0,0]
    elif m=='or' and p[1] in('0xffffffff','-1'): rg[p[0]]=0xffffffff
    elif m=='mov' and p[0] in('eax','ebx','ecx','edx','esi','edi'):
        v=gv(p[1]); rg.pop(p[0],None)
        if v is not None: rg[p[0]]=v
    elif m in('movss','movsd') and p[0].startswith('xmm'):
        q=re.match(r'^(dword|qword) ptr \[(0x[0-9a-f]+)\]$',p[1]); xm.pop(p[0],None)
        if q and S.ro(int(q.group(2),16)):
            A=int(q.group(2),16); xm[p[0]]=[S.d4(A)] if m=='movss' else [S.d4(A),S.d4(A+4)]
    elif m=='movaps' and p[0].startswith('xmm'):
        if p[1] in xm: xm[p[0]]=xm[p[1]]
        else: xm.pop(p[0],None)
    elif m=='fld':
        q=re.match(r'^(dword|qword) ptr \[(0x[0-9a-f]+)\]$',o)
        if q and S.ro(int(q.group(2),16)):
            A=int(q.group(2),16); fp.append(struct.unpack_from('<f' if q.group(1)=='dword' else '<d',S.im,A-S.b)[0])
        else: fp.append(None)
    elif m=='fld1': fp.append(1.0)
    elif m=='fldz': fp.append(0.0)
    elif m[0]=='f':
        if fp: fp[-1]=None
    elif p:
        r=p[0]
        if m not in('cmp','test'):
            for w in('eax','ebx','ecx','edx','esi','edi'):
                if r in(w,w[1:],w[1]+'l',w[1]+'h'): rg.pop(w,None)
        if r.startswith('xmm') and m not in('comiss','ucomiss'): xm.pop(r,None)
        if m in('mul','imul','div','idiv') and len(p)==1: rg.pop('eax',None); rg.pop('edx',None)
    elif m=='cdq': rg.pop('edx',None)
def calls(S,f,name,cap=10):
    b,lab=S.body(f); out=[]; seen=collections.defaultdict(set)
    todo=[(f,[],{},{},[])]; n=0
    while todo and n<4000:
        a,st,rg,xm,fp=todo.pop(); n+=1
        while a in b:
            if a in lab or a==f:
                k=(tuple(st[-12:]),tuple(sorted(rg.items())),tuple(sorted((x,tuple(y)) for x,y in xm.items())))
                if k in seen[a] or len(seen[a])>=cap: break
                seen[a].add(k)
            m,o,z=b[a]
            if m=='ret': break
            if m[0]=='j':
                T=[]
                if o.startswith('0x'): T=[int(o,16)]
                else:
                    q=re.search(r'\*4 \+ (0x[0-9a-f]+)\]',o)
                    if q:
                        B=int(q.group(1),16)
                        for j in range(600):
                            v=S.d4(B+4*j)
                            if v not in b: break
                            if v not in T: T.append(v)
                for t in T:
                    if t in b: todo.append((t,list(st),dict(rg),dict(xm),list(fp)))
                if m=='jmp': break
            else: step(S,b[a],st,rg,xm,fp,name,out,a)
            a+=z
    return out
def setup(a):
    O=Side(a[0]); C=Side(a[1]); G['O']=O; G['C']=C
    O.ro=lambda x: 0x15DC000<=x<0x184CB4D
    pe=pefile.PE(a[1],fast_load=True); s=[x for x in pe.sections if x.Name.startswith(b'.rdata')][0]
    lo=C.b+s.VirtualAddress; hi=lo+s.Misc_VirtualSize; C.ro=lambda x: lo<=x<hi
    P={}
    for l in open(a[3]):
        v,n=l.split(None,1); P[int(v,16)]=n.strip()
    M={}; W=set(P.values())
    for l in open(a[2],encoding='latin-1'):
        q=l.split()
        if len(q)>=3 and re.match(r'^[0-9a-f]{4}:[0-9a-f]{8}$',q[0]) and q[1] in W: M.setdefault(q[1],int(q[2],16))
    G['P']=P; G['M']=M; G['R']={v:k for k,v in M.items()}; G['sig']={}
def norm(S,k,v):
    if v is None: return None
    if k=='b': return v&0xff
    if k=='w': return v&0xffff
    if k=='f':
        return ('f','%.7g'%struct.unpack('<f',struct.pack('<I',v))[0])
    return S.val(v)
def tup(S,t,st):
    g=G['sig']
    if t not in g:
        try: g[t]=sig(t)
        except Exception: g[t]=None
    w=g[t]
    if not w: return None
    r=[]
    for i,k in enumerate(w):
        if k in('...','?stop'): break
        r.append(norm(S,k,st[i]) if i<len(st) else None)
    return tuple(r)
def same(a,b):
    if a is None or b is None or a==b: return True
    A=a[-1] if isinstance(a,tuple) and a[0]!='f' else a; B=b[-1] if isinstance(b,tuple) and b[0]!='f' else b
    if A==B: return True
    if isinstance(a,tuple) and isinstance(b,tuple):
        if a[0]=='s' and b[0]=='s': return a[1]==b[1]
        return a[0]!='f' and b[0]!='f' and {a[0],b[0]}!={'s','code'} and not(a[0]==b[0]=='s') and not('s' in(a[0],b[0]) and len(a[1] if a[0]=='s' else b[1])>5)
    return False
def eq(x,y): return all(same(a,b) for a,b in zip(x,y))
def tuples(w,f):
    k=(w,f)
    if k in G.setdefault('T',{}): return G['T'][k]
    S=G[w]; N=G['P'] if w=='O' else G['R']; d=collections.defaultdict(dict); ch=set()
    try:
        for ad,t,nm,st in calls(S,f,N):
            ch.add(t)
            if nm:
                x=tup(S,nm,st)
                if x: d[nm].setdefault(x,ad)
    except Exception: pass
    G['T'][k]=(d,ch); return d,ch
def near(w,f,c,depth):
    """every constant tuple for callee c in the functions called from f"""
    seen={f}; lay=[f]; out=[]
    for _ in range(depth):
        nx=[]
        for g in lay:
            for h in tuples(w,g)[1]:
                if h in seen or len(seen)>400: continue
                seen.add(h); nx.append(h); out+=list(tuples(w,h)[0].get(c,()))
        lay=nx
    return out
def one(f):
    P,M=G['P'],G['M']; n=P.get(f)
    if n not in M: return []
    if len(G.get('T',()))>60000: G['T'].clear()
    a=tuples('O',f)[0]; b=tuples('C',M[n])[0]; out=[]
    for c in set(a)|set(b):
        A=a.get(c,{}); B=b.get(c,{})
        m=[(x,ad) for x,ad in A.items() if any(v is not None for v in x) and not any(eq(x,y) for y in B)]
        k=[(y,ad) for y,ad in B.items() if any(v is not None for v in y) and not any(eq(x,y) for x in A)]
        if m:
            Z=near('C',M[n],c,3); m=[] if not Z and not B else [(x,ad) for x,ad in m if not any(eq(x,y) for y in Z)]
        if k:
            Z=near('O',f,c,3); k=[] if not Z and not A else [(y,ad) for y,ad in k if not any(eq(x,y) for x in Z)]
        if m or k: out.append((f,n,c,len(set(A.values())),len(set(B.values())),m,k))
    return out
if __name__=='__main__':
    setup(sys.argv[1:5])
    live=[int(l,16) for l in open('data/recomp/hook_allow.txt') if l.strip()]
    if len(sys.argv)>5: live=[int(x,16) for x in sys.argv[5:]]
    with ProcessPoolExecutor(10,initializer=setup,initargs=(sys.argv[1:5],)) as X:
        for R in X.map(one,live,chunksize=200):
            for f,n,c,x,y,miss,left in R:
                fl='same' if x==y else 'count'
                print('%08X %s %s | %s | %d %d | O %s | C %s'%(f,fl,n[:60],c[:60],x,y,' ; '.join('%X:%s'%(ad,repr(t)) for t,ad in miss[:4]),' ; '.join(repr(t) for t,ad in left[:4])))
