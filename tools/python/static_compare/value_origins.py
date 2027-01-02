# where call arguments, the object of a call, stored members and results come from: original against our copy.
# python tools/python/static_compare/value_origins.py EXE DLLBASE PAIRS [VA...]
import sys,re,os,struct,collections,bisect
if len(sys.argv)>3: os.environ['F_EX'],os.environ['F_DB'],os.environ['F_PF']=sys.argv[1:4]
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'arguments_read.py'),encoding='utf-8').read().split('# state: depth of esp')[0]; exec(src)
import ctypes
Q=('?',)
def undec(n):
    b=ctypes.create_string_buffer(8192); ctypes.windll.dbghelp.UnDecorateSymbolName(n.encode('latin-1'),b,8192,0); return b.value.decode('latin-1')
exec('def split'+open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'call_constants.py')).read().split('def split')[1].split('class Side')[0])
def crt():
    R={}; names={}
    for l in open('symbols/functions.csv',encoding='utf-8'):
        f=l.split(',')
        if ',crt,' in l: names.setdefault(f[1],[]).append(int(f[0],16))
    for l in open('data/recomp/crt_bind.tsv',encoding='utf-8'):
        f=l.rstrip('\n').split('\t')
        if len(f)<2: continue
        if f[1].startswith('0x'): R[f[0]]=int(f[1],16)
        elif len(names.get(f[1],[]))==1: R[f[0]]=names[f[1]][0]
    for m in re.finditer(r'ORIGINAL_RUNTIME\((\w+), *(0x[0-9A-Fa-f]+)\)',open('recomp/hooks/original_runtime.cpp').read()): R[m[1]]=int(m[2],16)
    for a,b in (('memmove',0x131D240),('memcpy',0x132C190),('memset',0x1333100),('_stricmp',0x1320590),('strstr',0x131D660),('floor',0x131FF06),('ceil',0x1320043),('__RTDynamicCast',0x131E6F1),('strchr',0),('bsearch',0x1321CA5),('modf',0x1321B84)):
        if b: R[a]=b
    return R
def load2():
    load(); at=G['at']
    G['va2s']={}; G['s2va']={}
    for l in open(PF):
        v,s=l[2:10].upper(),l[11:].strip(); G['va2s'][int(v,16)]=s; G['s2va'].setdefault(s,int(v,16))
    G['rv']={}
    for s,a in at.items():
        if s in G['s2va']: G['rv'][a]=G['s2va'][s]
        else: G['rv'].setdefault(a,s)
    for s,v in crt().items():
        for t in (s,'_'+s,'__imp_'+s):
            if t in at and at[t] not in G['rv'] or t in at and isinstance(G['rv'].get(at[t]),str): G['rv'][at[t]]=v
    b=[]
    for l in open(os.environ.get('F_BIND','build/hooks/bind.txt')):
        f=l.split()
        if len(f)==3: b.append((int(f[0],16),int(f[1],16),int(f[2],16)))
    b.sort(); G['bind']=b; G['bk']=[x[0] for x in b]
    for s in ('O','C'):
        p=pefile.PE(EX if s=='O' else DB+'.dll',fast_load=True); B=p.OPTIONAL_HEADER.ImageBase
        G['sec'+s]=[(B+x.VirtualAddress,B+x.VirtualAddress+max(x.Misc_VirtualSize,x.SizeOfRawData),x.Name.rstrip(b'\0').decode()) for x in p.sections]
    G['sig']={}
def secof(side,v):
    for a,b,n in G['sec'+side]:
        if a<=v<b: return n
def const(side,v):
    """meaning of a 32-bit constant"""
    if v<0x400000: return ('k',v)
    n=secof(side,v)
    if not n: return ('k',v)
    if n=='.text':
        if side=='O': return ('code',v)
        r=G['rv'].get(v); return ('code',r) if r is not None else Q
    b,im=G[side]; z=im[v-b:v-b+300]; e=z.find(b'\0')
    if e>3 and all(32<=c<127 or c in(9,10,13) for c in z[:e]): return ('s',z[:e].decode('latin1'))
    if side=='O': return ('g',v) if n=='.data' else Q
    r=v-0x10000000; i=bisect.bisect_right(G['bk'],r)-1
    if i>=0 and G['bind'][i][0]<=r<G['bind'][i][0]+max(G['bind'][i][1],1): return ('g',G['bind'][i][2]+r-G['bind'][i][0])
    return Q
def depth(v):
    return 1+depth(v[1]) if v[0] in('m','l') else 1
def defi(v): return v is not None and not (v==Q or v[0]=='?' or (v[0] in('m','l') and not defi(v[1])))
def mem(b,o):
    if b is None or not defi(b) or b[0]=='loc': return Q
    if b[0]=='l': b,o=b[1],o+b[2]
    if b[0] in('k','code','s'): return Q
    if b[0]=='g': return ('m',('g',b[1]+o),0)
    o=((o+0x80000000)&0xffffffff)-0x80000000
    if o>=0x400000: return Q
    return ('m',b,o) if depth(b)<5 else Q
def lea(b,o):
    if b is None or not defi(b): return Q
    if b[0]=='l': b,o=b[1],o+b[2]
    if b[0]=='k': return ('k',(b[1]+o)&0xffffffff)
    if b[0]=='g': return ('g',b[1]+o)
    if b[0] in('code','s','loc'): return Q if b[0]!='loc' else b
    o=((o+0x80000000)&0xffffffff)-0x80000000
    return ('l',b,o) if o else b
PRO={'__EH_prolog3','__EH_prolog3_GS','__EH_prolog3_catch','__EH_prolog3_catch_GS'}
def key(side,t):
    if side=='O': return t
    return G['rv'].get(t,'%X'%t)
def analyse(side,a0):
    # blocks
    lead={a0}; seen=set(); st=[a0]; succ={}; tail=set(); ctail=set()
    while st:
        a=st.pop()
        while a not in seen:
            x=get(side,a)
            if x is None: break
            seen.add(a)
            if len(seen)>9000: return None
            m=x.mnemonic
            if m in('ret','int3'): break
            if m=='call' and x.operands[0].type==X86_OP_IMM and x.operands[0].imm in G['noret']: break
            if m[0]=='j':
                o=x.operands[0]; T=[]
                if o.type==X86_OP_IMM:
                    if m=='jmp' and not(a0-0x20000<o.imm<a0+0x20000): tail.add(a); break
                    if m=='jmp' and o.imm!=a0 and key(side,o.imm)!=('%X'%o.imm) and side=='C' and o.imm in G['rv']: tail.add(a); break
                    if m=='jmp' and side=='O' and o.imm in G['va2s']: tail.add(a); break
                    if m!='jmp' and o.imm!=a0 and (o.imm in G['va2s'] if side=='O' else isinstance(G['rv'].get(o.imm),int)): ctail.add(a)
                    else: T=[o.imm]
                elif o.type==X86_OP_MEM and o.mem.index: T=table(side,x)
                succ[a]=T; lead.update(T); st+=T
                if m=='jmp': break
                lead.add(a+x.size)
            a+=x.size
    # escaped locals
    E=[]
    ev={}
    IN={a0:(0,None,{'ecx':('this',)},())}; work=[a0]; cnt=collections.Counter()
    def setk(V,k,v): V[k]=v if v is not None else Q
    def rd(V,q):
        if q in V: return V[q]
        return ('a',q) if q>=4 else Q
    while work:
        b=work.pop(); cnt[b]+=1
        if cnt[b]>12: continue
        sp,bp,V,fp=IN[b]; V=dict(V); fp=list(fp); a=b; out=[]
        while True:
            x=get(side,a)
            if x is None: break
            m=x.mnemonic; ops=x.operands; n=a+x.size
            def slot(o):
                if o.type!=X86_OP_MEM or o.mem.index: return None
                if o.mem.base==X86_REG_ESP: return o.mem.disp-sp
                if o.mem.base==X86_REG_EBP and bp is not None: return o.mem.disp+bp
                return None
            def val(o):
                if o.type==X86_OP_IMM: return const(side,o.imm&0xffffffff)
                if o.type==X86_OP_REG:
                    r=R32.get(o.reg) or SUB.get(o.reg); return V.get(r,Q) if r not in('esp',None) else Q
                if o.type==X86_OP_MEM:
                    if x.disp_size and o.mem.segment: return Q
                    q=slot(o)
                    if q is not None: return rd(V,q)
                    if o.mem.index: return Q
                    if not o.mem.base:
                        v=o.mem.disp&0xffffffff; n_=secof(side,v)
                        if n_=='.rdata' and m.startswith('f'):
                            B,im=G[side]; f=struct.unpack_from('<f' if o.size==4 else '<d',im,v-B)[0]; return ('f',f)
                        g=const(side,v); return ('m',g,0) if g[0]=='g' else Q
                    return mem(V.get(R32.get(o.mem.base),Q),o.mem.disp)
                return Q
            def put(o,v):
                if o.type==X86_OP_REG:
                    r=R32.get(o.reg) or SUB.get(o.reg)
                    if r: setk(V,r,v)
                elif o.type==X86_OP_MEM:
                    q=slot(o)
                    if q is not None:
                        setk(V,q,v)
                        if o.size==8: setk(V,q+4,Q)
                    elif not o.mem.index and not o.mem.segment:
                        if o.mem.base:
                            d=mem(V.get(R32.get(o.mem.base),Q),o.mem.disp)
                            if defi(d): ev.setdefault(a,{})['S']=(d,v,o.size)
                        else:
                            g=const(side,o.mem.disp&0xffffffff)
                            if g[0]=='g': ev.setdefault(a,{})['S']=(('m',g,0),v,o.size)
            stop=False
            if m=='ret':
                ev[a]={'R':V.get('eax',Q),'F':fp[-1] if fp else None}; stop=True; T=[]
            elif m=='int3': stop=True; T=[]
            elif m=='jmp':
                stop=True; T=succ.get(a,[])
                if a in tail:
                    t=ops[0].imm; k=key(side,t); ev[a]={'C':(k,V.get('ecx',Q),tuple(rd(V,-sp+4+4*i) for i in range(10)))}; T=[]
            elif m[0]=='j':
                stop=True; T=succ.get(a,[])+[n]
                if a in ctail: ev[a]={'C':(key(side,ops[0].imm),V.get('ecx',Q),tuple(rd(V,-sp+4+4*i) for i in range(10)))}
            elif m=='call':
                o=ops[0]
                if o.type==X86_OP_IMM:
                    t=o.imm
                    if t in G['noret']: break
                    k=key(side,t); nm=k if isinstance(k,str) else None
                    if nm in PRO or (side=='O' and t==0x131E0A8):
                        bp=-4; sp=0x1000; ecx=V.get('ecx'); V={q:v for q,v in V.items() if not isinstance(q,str) and q>=4}; V['ecx']=ecx if ecx else Q
                    else:
                        ev[a]={'C':(k,V.get('ecx',Q),tuple(V.get(-sp+4*i,Q) for i in range(10)))}
                        p=pops(side,t)
                        if nm in('__chkstk','__alloca_probe') or (side=='O' and t==0x131FFE0): sp=0x3000; p=0
                        for r in('eax','ecx','edx'): V[r]=Q
                        V['eax']=('r',k)
                        sp=sp-p if p is not None else 0x100000+(a&0xffff)*16
                        for q in [q for q in V if not isinstance(q,str) and any(l<=q<l+0x100 for l in E)]: V[q]=Q
                        for l in E:
                            if l>=4:
                                for q in range(l,l+4): V[q]=Q
                        fp=[('r',k)]
                else:
                    d=val(o); ev[a]={'V':(d,V.get('ecx',Q),tuple(V.get(-sp+4*i,Q) for i in range(10)))}
                    for r in('eax','ecx','edx'): V[r]=Q
                    sp=0x100000+(a&0xffff)*16; fp=[]
                    for q in [q for q in V if not isinstance(q,str) and (q<-0x900 or any(l<=q<l+0x100 for l in E))]: V[q]=Q
                    for l in E:
                        if l>=4:
                            for q in range(l,l+4): V[q]=Q
            elif m=='push': v=val(ops[0]); sp+=4; V[-sp]=v
            elif m=='pop':
                v=V.get(-sp,Q); sp-=4; put(ops[0],v)
                if ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_EBP: bp=None
            elif m=='leave': sp=-(bp or 0)-4; bp=None
            elif m in('sub','add') and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_ESP:
                if ops[1].type==X86_OP_IMM:
                    d=ops[1].imm; d=d-(1<<32) if d>=1<<31 else d; sp=sp+d if m=='sub' else sp-d
                    if m=='sub' and 0<d<256:
                        for i in range(0,d,4): V[-sp+i]=Q
                else: sp=0x3000
            elif m=='and' and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_ESP: sp=0x2000
            elif m=='mov' and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_EBP and ops[1].type==X86_OP_REG and ops[1].reg==X86_REG_ESP: bp=-sp
            elif m=='mov' and ops[0].type==X86_OP_REG and ops[0].reg==X86_REG_ESP: sp=-bp if ops[1].type==X86_OP_REG and ops[1].reg==X86_REG_EBP and bp is not None else 0x4000
            elif m in('mov','movzx','movsx'): put(ops[0],val(ops[1]))
            elif m=='lea':
                o=ops[1]; q=slot(o)
                if q is not None: E.append(q) if q not in E else None; v=('loc',)
                elif o.mem.index or not o.mem.base: v=Q
                else: v=lea(V.get(R32.get(o.mem.base),Q),o.mem.disp)
                if not(ops[0].reg==o.mem.base and o.mem.disp==0 and not o.mem.index): put(ops[0],v)
            elif m=='xor' and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_REG and ops[0].reg==ops[1].reg: put(ops[0],('k',0))
            elif m=='or' and ops[1].type==X86_OP_IMM and ops[1].imm&0xff==0xff and ops[1].imm in(-1,0xffffffff): put(ops[0],('k',0xffffffff))
            elif m in('add','sub') and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_IMM: put(ops[0],lea(val(ops[0]),ops[1].imm if m=='add' else -ops[1].imm))
            elif m in('inc','dec') and ops[0].type==X86_OP_REG: put(ops[0],lea(val(ops[0]),1 if m=='inc' else -1))
            elif m=='and' and ops[1].type==X86_OP_IMM and ops[1].imm in(0xff,0xffff) and ops[0].type==X86_OP_REG: pass
            elif m in('cmp','test','nop','cld','sahf','fnstsw','wait','fldcw','fnstcw','fwait'):
                if m=='fnstsw': V['eax']=Q
            elif m=='cdq': V['edx']=Q
            elif m in('mul','div','idiv') or (m=='imul' and len(ops)==1): V['eax']=Q; V['edx']=Q
            elif m=='xchg':
                u,w=val(ops[0]),val(ops[1]); put(ops[0],w); put(ops[1],u)
            elif m.startswith('rep') or m[:4] in('movs','stos','lods','scas','cmps'):
                for r in('eax','ecx','esi','edi'): V[r]=Q
            elif m[0]=='f':
                if m=='fld': fp.append(val(ops[0]) if ops[0].type==X86_OP_MEM else Q)
                elif m=='fld1': fp.append(('f',1.0))
                elif m=='fldz': fp.append(('f',0.0))
                elif m in('fst','fstp'):
                    v=fp[-1] if fp else Q
                    if ops and ops[0].type==X86_OP_MEM: put(ops[0],v)
                    elif m=='fstp' and len(fp)>1 and ops and x.op_str.strip() not in('st(0)',''): fp[-2:]=[v]; fp.append(v)
                    if m=='fstp' and fp: fp.pop()
                elif m in('fistp','fist'):
                    put(ops[0],Q)
                    if m=='fistp' and fp: fp.pop()
                elif m in('fild',): fp.append(Q)
                elif m in('fcom','fucom','ftst'): pass
                elif m in('fcomp','fucomp'): fp and fp.pop()
                elif m in('fcompp','fucompp'): del fp[-2:]
                else: fp=[]
            elif ops:
                put(ops[0],Q)
            if stop: break
            a=n
            if a in lead: T=[a]; break
        else: T=[]
        if x is None: continue
        if m=='call' and ops[0].type==X86_OP_IMM and ops[0].imm in G['noret']: continue
        for t in T:
            if t not in IN: IN[t]=(sp,bp,dict(V),tuple(fp)); work.append(t); continue
            s0,b0,V0,f0=IN[t]; ch=False
            N={}
            for q in set(V0)|set(V):
                u=V0.get(q,('a',q) if not isinstance(q,str) and q>=4 else Q); w=V.get(q,('a',q) if not isinstance(q,str) and q>=4 else Q)
                N[q]=u if u==w else Q
                if N[q]!=u: ch=True
            s1=s0
            if sp!=s0:
                s1=0x200000+(t&0xffff)*16
                if s1!=s0: ch=True
            b1=b0 if b0==bp else None
            if b1!=b0: ch=True
            f1=f0 if f0==tuple(fp) else ()
            if f1!=f0: ch=True
            if ch: IN[t]=(s1,b1,N,f1); work.append(t)
    return ev
def sg(k):
    c=G['sig']
    if k in c: return c[k]
    s=G['va2s'].get(k) if isinstance(k,int) else k
    w=sig(s) if s and s.startswith('?') else None
    c[k]=(w,bool(s and re.search(r'@@[QAIUEM][AB]E',s)) if s else False,s); return c[k]
def norm(v,kd,both):
    """v as the callee sees it; Q when it cannot be compared"""
    if not defi(v): return Q
    def has(v): return (v[0]=='r' and v[1] not in both) or v[0]=='loc' or (v[0] in('m','l') and has(v[1]))
    if v[0]=='loc': return v
    if has(v): return Q
    if kd=='f':
        if v[0]=='k': return ('f',round(struct.unpack('<f',struct.pack('<I',v[1]))[0],6))
        if v[0]=='f': return ('f',round(v[1],6))
    if kd=='d' or kd=='q': return Q
    if kd=='b' and v[0]=='k': return ('k',v[1]&0xff)
    if kd=='w' and v[0]=='k': return ('k',v[1]&0xffff)
    return v
def show(v):
    if v==Q: return '?'
    if v[0]=='m': return '[%s%s]'%(show(v[1]),'+%X'%v[2] if v[2] else '')
    if v[0]=='l': return '(%s%+X)'%(show(v[1]),v[2])
    if v[0]=='a': return 'a%X'%v[1]
    if v[0]=='k': return '%X'%v[1]
    if v[0]=='f': return '%gf'%v[1]
    if v[0]=='g': return 'g%X'%v[1]
    if v[0]=='r': return 'r:%s'%(('%X'%v[1]) if isinstance(v[1],int) else v[1][:30])
    if v[0]=='s': return repr(v[1][:30])
    if v[0]=='code': return 'code:%s'%(('%X'%v[1]) if isinstance(v[1],int) else v[1][:30])
    return v[0]
def one2(C):
    if 'va2s' not in G: load2()
    R=[]
    for v,s in C:
        a=G['at'].get(s)
        if a is None: continue
        if len(G['ins'])>300000: G['ins'].clear()
        try: A=analyse('O',int(v,16)); B=analyse('C',a)
        except Exception as e: R.append((v,s,'ERR '+repr(e)[:100])); continue
        if A is None or B is None: continue
        own=sg(int(v,16)) if int(v,16) in G['va2s'] else (None,False,s)
        u=undec(s); ret=re.sub(r'^(public|private|protected): ','',u); ret=re.sub(r'^(virtual|static) ','',ret)
        g={}
        for i,D in enumerate((A,B)):
            for ad,e in D.items():
                if 'C' in e: g.setdefault(('C',e['C'][0]),([],[]))[i].append(e['C'][1:])
                if 'V' in e and e['V'][0]!=Q and defi(e['V'][0]): g.setdefault(('V',e['V'][0]),([],[]))[i].append(e['V'][1:])
                if 'S' in e: g.setdefault(('S',e['S'][0],e['S'][2]),([],[]))[i].append(e['S'][1:])
                if 'R' in e and not ret.startswith('void ') and not s.startswith(('??1','??0')) :
                    r=e['R'] if not ret.startswith(('float ','double ')) else e['F'] or Q
                    g.setdefault(('R',),([],[]))[i].append((r,'f' if ret.startswith('float ') else 'b' if ret.startswith('bool ') else 'i'))
        both={k[1] for k,(x,y) in g.items() if k[0]=='C' and x and y}
        for k,(x,y) in g.items():
            if not x or not y: continue
            if k[0]=='C':
                w,th,nm=sg(k[1])
                if w is None or '...' in w: kinds=[]
                else: kinds=w[:w.index('?stop')] if '?stop' in w else w
                if nm and nm.startswith(('??2','??3','??_U','??_V')): continue
                f=lambda e:((norm(e[0],'p',both) if th else Q),)+tuple(norm(e[1][i],kd,both) if i<10 else Q for i,kd in enumerate(kinds))
                X=[f(e) for e in x]; Y=[f(e) for e in y]
            elif k[0]=='V':
                def okv(v): return not(v[0]=='r' and v[1] not in both) and not (v[0] in('m','l') and not okv(v[1]))
                if not okv(k[1]): continue
                f=lambda e:(norm(e[0],'p',both),); X=[f(e) for e in x]; Y=[f(e) for e in y]
            elif k[0]=='S':
                d=k[1]
                f=lambda e:(norm(e[0],'b' if e[1]==1 else 'w' if e[1]==2 else 'x',both),); X=[f(e) for e in x]; Y=[f(e) for e in y]
                # a float stored as an integer constant
                def fx(t):
                    q=t[0]
                    if q[0]=='f': return (('k',struct.unpack('<I',struct.pack('<f',q[1]))[0]),) if abs(q[1])<1e38 else (Q,)
                    return t
                X=[fx(t) for t in X]; Y=[fx(t) for t in Y]
            else:
                f=lambda e:(norm(e[0],e[1],both),); X=[f(e) for e in x]; Y=[f(e) for e in y]
            def comp(p,q): return all(i==j or i==Q or j==Q or (i==('loc',))!=(j==('loc',)) and False for i,j in zip(p,q))
            p=sorted({t for t in X if not any(comp(t,q) for q in Y)},key=repr); q=sorted({t for t in Y if not any(comp(t,z) for z in X)},key=repr)
            if p or q:
                nmk=('%X'%k[1] if isinstance(k[1],int) else k[1][:40]) if k[0]=='C' else show(k[1]) if k[0] in('S','V') else ''
                R.append((v,s,('= ' if len(x)==len(y) else '# ')+'%s %s %d/%d O %s | C %s'%(k[0],nmk,len(x),len(y),' ; '.join('('+','.join(show(i) for i in t)+')' for t in p)[:200],' ; '.join('('+','.join(show(i) for i in t)+')' for t in q)[:200])))
    return R
if __name__=='__main__':
    live={l.strip().upper() for l in open('data/recomp/hook_allow.txt')}
    P=[(l[2:10],l[11:].strip()) for l in open(PF)]
    P=[p for p in P if p[0].upper() in live and (len(sys.argv)<5 or p[0] in sys.argv[4:])]; C=[P[i:i+150] for i in range(0,len(P),150)]
    if len(P)<50:
        for c in C:
            for r in one2(c): print(r[0],r[2],'#',r[1][:90])
    else:
        with ProcessPoolExecutor(5) as e:
            for r in e.map(one2,C):
                for t in r: print(t[0],t[2],'#',t[1][:120])
