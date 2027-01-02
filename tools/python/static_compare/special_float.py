# special float instructions (and library maths calls) of each function, original against a rebuilt x87 DLL, callees followed 2 deep
#   python tools/python/static_compare/special_float.py EXE DLL MAP PAIRS
import re,sys,capstone,pefile,collections,concurrent.futures
EXE,DLL,MAP,PAIRS=sys.argv[1:5]
W={'fsqrt':'sqrt','fsin':'sin','fcos':'cos','fsincos':'sincos','fptan':'tan','fpatan':'atan','fabs':'abs','fyl2x':'log','f2xm1':'exp','frndint':'round','fprem':'mod'}
LIBO={0x131FF06:'floor',0x131E2B0:'pow',0x131F4FA:'mod',0x131E27C:'ftol'}
LIBC={'_floor':'floor','__CIpow':'pow','_pow':'pow','__CIfmod':'mod','_fmod':'mod','_ceil':'ceil','__CIsqrt':'sqrt','_sqrt':'sqrt','__CIexp':'exp','__CIacos':'acos','__CIasin':'asin','__CIlog':'log','_exp':'exp','_acos':'acos','_asin':'asin','_log':'log','__CIlog10':'log10','_sinf':'sin','_cosf':'cos','_sqrtf':'sqrt','_floorf':'floor','_ceilf':'ceil','_powf':'pow','_fmodf':'mod','_tanf':'tan','__CItan':'tan','__CIsin':'sin','__CIcos':'cos','__CIatan':'atan','__CIatan2':'atan','_atan2':'atan','_atan':'atan'}
G={}
def load(w):
    pe=pefile.PE(DLL if w else EXE,fast_load=True); im=bytes(pe.get_memory_mapped_image()); base=pe.OPTIONAL_HEADER.ImageBase
    lib={}
    if w:
        for l in open(MAP,encoding='latin1'):
            m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
            if m and m[1] in LIBC: lib[int(m[2],16)]=LIBC[m[1]]
    else: lib=LIBO
    return im,base,lib,capstone.Cs(3,4),{}
def scan(w,f):
    if w not in G: G[w]=load(w)
    im,base,lib,md,memo=G[w]
    if f in memo: return memo[f]
    C=collections.Counter(); K=[]; far=f
    for x in md.disasm(im[f-base:f-base+12000],f):
        o=x.mnemonic
        if o in W: C[W[o]]+=1
        elif o in('sqrtss','sqrtsd'): C['sqrt']+=1
        elif o in('call','jmp') and x.op_str.startswith('0x'):
            t=int(x.op_str,16)
            if t in lib: C[lib[t]]+=1
            elif o=='call' or not f<=t<f+12000: K.append(t)
        if o[0]=='j' and x.op_str.startswith('0x') and f<=int(x.op_str,16)<f+12000: far=max(far,int(x.op_str,16))
        if (o.startswith('ret') or o=='jmp') and x.address>=far or o=='int3': break
    memo[f]=(C,K); return memo[f]
def deep(w,f,d):
    S=set(); todo=[f]; seen=set()
    for i in range(d+1):
        nx=[]
        for g in todo:
            if g in seen or len(seen)>60: continue
            seen.add(g); C,K=scan(w,g); S|=set(C); nx+=K
        todo=nx
    return S
def one(L):
    R=[]
    for v,c,s in L:
        A=set(scan(0,v)[0])-{'abs','ftol'}; B=set(scan(1,c)[0])-{'abs','ftol'}
        a=A-B; b=B-A
        if a: a-=deep(1,c,3)
        if b: b-=deep(0,v,3)
        if a or b: R.append((v,sorted(a),sorted(b),s))
    return R
if __name__=='__main__':
    at={}
    for l in open(MAP,encoding='latin1'):
        m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
        if m: at.setdefault(m[1],int(m[2],16))
    live={l.strip().upper() for l in open('build/_livel.txt')}
    L=[(int(l[2:10],16),at[l[11:].strip()],l[11:].strip()) for l in open(PAIRS) if l[2:10].upper() in live and l[11:].strip() in at]
    with concurrent.futures.ProcessPoolExecutor(10) as ex: R=sum(ex.map(one,[L[i::60] for i in range(60)]),[])
    print(len(L),len(R))
    for v,a,b,s in sorted(R): print('%08X O %s C %s %s'%(v,','.join(a) or '-',','.join(b) or '-',s[:90]))
