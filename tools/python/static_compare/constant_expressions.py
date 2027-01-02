# constant float expressions the original computes at run time (const op const ... store): exact float32 result against
# the floats our body uses; prints those where ours only has a neighbour (relative distance below 2e-6)
import re,sys,struct,capstone,pefile,os
import numpy as np
md=capstone.Cs(3,4)
R,P=sys.argv[1:3]
RT={int(l.split()[0],16):float(l.split()[1]) for l in open('build/float_globals.tsv')}
ei=pefile.PE(os.environ['SWG_EXE'],fast_load=True); eb=0x400000; em=bytes(ei.get_memory_mapped_image())
dl=pefile.PE(R+'.dll',fast_load=True); dm=bytes(dl.get_memory_mapped_image()); db=dl.OPTIONAL_HEADER.ImageBase
M={}
for l in open(R+'.map',encoding='latin1'):
    m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m: M.setdefault(m[1],int(m[2],16))
live={l.strip().upper() for l in open('build/_livel.txt')}
def body(img,ba,a):
    far=a
    for x in md.disasm(img[a-ba:a-ba+9000],a):
        yield x
        if x.mnemonic[0]=='j' and x.op_str.startswith('0x') and a<=int(x.op_str,16)<a+9000: far=max(far,int(x.op_str,16))
        if (x.mnemonic.startswith('ret') or x.mnemonic=='jmp') and x.address>=far: return
        if x.mnemonic=='int3': return
AB=re.compile(r'(qword|dword) ptr \[0x([0-9a-f]{6,8})\]')
def val(img,ba,x):
    m=AB.search(x.op_str)
    if not m: return None
    a=int(m[2],16); n=8 if m[1]=='qword' else 4
    if img is em:
        if a in RT and n==4: return float(np.float32(RT[a]))
        if not 0x15DC000<=a<0x184D000: return None
    elif not ba+0x1000<=a<ba+len(img)-8: return None
    return struct.unpack('<d' if n==8 else '<f',img[a-ba:a-ba+n])[0]
LD=np.float64
def orig(a):
    st=[]; out=[]
    for x in body(em,eb,a):
        o=x.mnemonic; s=x.op_str
        if o[0]!='f':
            if o=='call' or o[0]=='j': st=[]
            continue
        c=val(em,eb,x)
        if o=='fld': st.append((c,0) if c is not None else None); continue
        if o in('fld1','fldz'): st.append((1.0 if o=='fld1' else 0.0,0)); continue
        if o in('fmul','fdiv','fadd','fsub','fdivr','fsubr') and 'st' not in s:
            t=st[-1] if st else None
            if t and c is not None:
                v={'fmul':t[0]*c,'fadd':t[0]+c,'fsub':t[0]-c,'fsubr':c-t[0],'fdiv':t[0]/c if c else None,'fdivr':c/t[0] if t[0] else None}[o]
                st[-1]=(v,t[1]+1) if v is not None else None
            elif st: st[-1]=None
            continue
        if o in('fstp','fst'):
            t=st[-1] if st else None
            if t and t[1]: out.append((x.address,float(np.float32(t[0]))))
            if o=='fstp' and st: st.pop()
            continue
        if o in('fnstsw','fnstcw','fldcw','fwait'): continue
        st=[]
    return out
def ours(a):
    F=set()
    for x in body(dm,db,a):
        v=val(dm,db,x)
        if v is not None:
            F.add(float(np.float32(v)))
            m=AB.search(x.op_str); p=int(m[2],16)
            if 'xmm' in x.op_str or 'ps' in x.mnemonic:
                for k in range(4): F.add(struct.unpack('<f',dm[p-db+4*k:p-db+4*k+4])[0])
        for m in re.finditer(r'(?<![\[+\- ] )0x([0-9a-f]{8})\b',x.op_str):
            F.add(struct.unpack('<f',struct.pack('<I',int(m[1],16)))[0])
    return F
n=0
np.seterr(all='ignore')
for l in open(P):
    v,s=l[2:10],l[11:].strip()
    if v.upper() not in live or s not in M: continue
    o=orig(int(v,16))
    if not o: continue
    n+=len(o); F=ours(M[s])
    for a,t in o:
        if t in F or -t in F: continue
        near=[f for f in F if f==f and f and abs(abs(f)-abs(t))<=2e-6*abs(t)]
        print(v,'%X'%a,'%.9g'%t,'ours '+' '.join('%.9g'%f for f in near) if near else 'not there','|',s[:80])
print('expressions',n,file=sys.stderr)
