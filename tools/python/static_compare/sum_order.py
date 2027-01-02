# sums and products that are equal as algebra but grouped differently in the original (O) and in ours (C)
#   python tools/python/static_compare/sum_order.py DLLBASE PAIRS LISTFILE|VA... [-p PATHS]   -> build/sum_order.txt (one block per function)
import sys,re,os,hashlib,concurrent.futures
if 'F446' not in os.environ: os.environ['F446']='\x01'.join(sys.argv[1:])
AR=os.environ['F446'].split('\x01'); NP=40
if '-p' in AR: k=AR.index('-p'); NP=int(AR[k+1]); AR=AR[:k]+AR[k+2:]
sys.argv=['x',AR[0],AR[1]]
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'x87_expressions.py')).read().split("if __name__")[0]
i=src.index('def add(a,b'); j=src.index('def run(w,f,path):')
src=src[:i]+r'''
CAN={}; NODE={}
def atom(s):
    s=re.sub(r'loc[0-9A-F]+','L',s); s=re.sub(r'\bg-?[0-9A-F]+','G',s); s=re.sub(r'\be[a-z]x\d+','q',s); s=re.sub(r'L\.-?[0-9A-F]+','L',s)
    return (1,('a',s))
def can(s):
    r=CAN.get(s)
    if r is None:
        if s.startswith('-') and s[1:] in CAN: g,n=CAN[s[1:]]; r=(-g,n)
        else: r=atom(s)
        CAN[s]=r
    return r
def show(n):
    if n[0]=='a': return n[1]
    if n[0]=='+': return '{'+' '.join(('+' if g>0 else '-')+show(x) for g,x in n[1])+'}'
    return '['+' '.join(show(x) for x in n[1])+']'
FORM={}
def form(s,op):
    f=FORM.get(s)
    if f and f[0]==op: return f[1]
    return show(can(s)[1])
def h(s): return hashlib.md5(s.encode()).hexdigest()[:6]
def add(a,b,s='+'):
    x,y=can(a),can(b); T=[]
    for (g,n),q in ((x,1),(y,-1 if s=='-' else 1)):
        if n[0]=='+': T+=[(g*q*e,z) for e,z in n[1]]
        else: T.append((g*q,n))
    T.sort(key=lambda t:(show(t[1]),t[0])); g=T[0][0]; T=tuple((e*g,z) for e,z in T); n=('+',T)
    l,r=sorted((form(a,'+'),form(b,'+'))); fm='(%s %s %s)'%(l,'~',r)
    return reg(n,g,fm,'+')
def mul(a,b):
    x,y=can(a),can(b); T=[]
    for g,n in (x,y): T+= list(n[1]) if n[0]=='*' else [n]
    T.sort(key=show); n=('*',tuple(T))
    l,r=sorted((form(a,'*'),form(b,'*'))); return reg(n,x[0]*y[0],'(%s * %s)'%(l,r),'*')
def reg(n,g,fm,op):
    k=show(n)
    if len(k)>300: k2='v'+h(k); NODE.setdefault(k2,{})[h(fm)]=(k[:150]+'...',fm); n=('a',k2); nm='E'+h(k+fm)+('m' if g<0 else ''); CAN[nm]=(g,n); return nm
    if len(n[1])>2: NODE.setdefault(k,{})[fm]=1
    nm='E'+h(k+'|'+fm)+('m' if g<0 else ''); CAN[nm]=(g,n); FORM[nm]=(op,fm); TXT[nm]=k; return nm
TXT={}
'''+src[j:]
src=src.replace("if a[0]=='S' and len(v)>40: M[a]=nm(a)","pass")
src=src.replace("R['eax']='r%d'%calls; R['ecx']='ecx%d'%calls; R['edx']='edx%d'%calls","R['eax']='r_'+nn; R['ecx']='ecx%d'%calls; R['edx']='edx%d'%calls").replace("S.insert(0,'f%d'%calls)","S.insert(0,'f_'+nn)")
src=src.replace("S[0]='-'+S[0]","S[0]=neg(S[0])").replace("'(%s / %s)'%(a,b)","dv(a,b)").replace("'(%s / %s)'%(b,a)","dv(b,a)").replace("S[0]='%s(%s)'%(o[1:],S[0])","S[0]=fn(o[1:],S[0])").replace("S[0]='sqrt(%s)'%S[0]","S[0]=fn('sqrt',S[0])")
src=src.replace("isinstance(v,str) and ('*' in v or '(' in v)","isinstance(v,str) and v in CAN").replace("if a[0]!='S' or ' + ' in v or ' - ' in v or '*' in v: out","if 1: out")
src=src.replace("R['eax']='int(%s)'%S.pop(0)","R['eax']=fn('int',S.pop(0))")
src=src.replace("if i: s+='+%s*%d'%(R.get(i),o.mem.scale)","if i: iv=R.get(i); s,d=(s,d+int(iv)*o.mem.scale) if isinstance(iv,str) and re.fullmatch(r'-?\\d+',iv) else (s+'+%s*%d'%(iv,o.mem.scale),d)")
src=src.replace("str(ld(addr(x,ops[0]),ops[0].size==8))","fl(ld(addr(x,ops[0]),ops[0].size==8),o)").replace("ld(addr(x,ops[0]),ops[0].size==8); cmpv","fl(ld(addr(x,ops[0]),ops[0].size==8),o); cmpv")
exec(src)
def fl(v,o):
    v=str(v)
    if o[1]!='i' and re.fullmatch(r'-?\d{7,}',v): v='%.9g'%struct.unpack('<f',struct.pack('<I',int(v)&0xffffffff))[0]
    return v
def neg(s):
    g,n=can(s); nm=s[:-1] if s.endswith('m') and s[0]=='E' else (s+'m' if s[0]=='E' else '-'+s); CAN[nm]=(-g,n)
    if s in FORM: FORM[nm]=FORM[s]
    return nm
def dv(a,b):
    (g,x),(q,y)=can(a),can(b); k='(%s / %s)'%(show(x),show(y)); k=k if len(k)<300 else 'v'+h(k); nm='D'+h(k); CAN[nm]=(g*q,('a',k)); return nm if g*q>0 else neg(nm)
def fn(f,a):
    g,n=can(a); k='%s(%s%s)'%(f,'-' if g<0 and f!='abs' else '',show(n)); k=k if len(k)<300 else 'v'+h(k); nm='F'+h(k); CAN[nm]=(1,('a',k)); return nm
def side(w,f):
    CAN.clear(); NODE.clear(); FORM.clear(); seen=set(); todo=['']; r=0
    while todo and r<NP:
        p=todo.pop(0)
        if p in seen: continue
        seen.add(p); r+=1
        try: o=run(w,f,p)
        except Exception: continue
        js=[t for t in o if ' taken [' in t]
        for i in range(len(p),min(len(js),24)): todo.append(p+'N'*(i-len(p))+'T')
    return {k:dict(v) for k,v in NODE.items()}
def one(v):
    s=P.get(v)
    if s not in at: return v,None
    a=side(0,int(v,16)); b=side(1,at[s]); out=[]
    for k in a:
        if k in b and not (set(a[k])&set(b[k])): out.append(('=',k,list(a[k]),list(b[k]),a[k],b[k]))
        elif k in b and set(a[k])!=set(b[k]): out.append(('~',k,list(a[k]),list(b[k]),a[k],b[k]))
    oo=[k for k in a if k not in b]; oc=[k for k in b if k not in a]
    return v,(out,oo,oc)
if __name__=='__main__':
    L=AR[2:]
    if len(L)==1 and os.path.exists(L[0]): L=[l.split()[0].upper().zfill(8) for l in open(L[0]) if l.strip()]
    else: L=[x.upper().zfill(8) for x in L]
    with concurrent.futures.ProcessPoolExecutor(min(10,len(L))) as ex: R=list(ex.map(one,L))
    g=open('build/sum_order.txt','w'); n=0
    for v,r in R:
        if r is None: print(v,'not in map',file=g); continue
        out,oo,oc=r; n+=bool([o for o in out if o[0]=='='])
        print('== %s %s  grouped differently %d, some %d, only O %d, only C %d'%(v,P[v][:90],sum(o[0]=='=' for o in out),sum(o[0]=='~' for o in out),len(oo),len(oc)),file=g)
        for t,k,x,y,xa,ya in out:
            f=lambda q,d:(d[q][1] if isinstance(d[q],tuple) else q)[:260]
            print(' ',t,'O',' || '.join(f(q,xa) for q in x[:3]),file=g); print('    C',' || '.join(f(q,ya) for q in y[:3]),file=g)
        for k in oo[:6]: print('   o',k[:230],file=g)
        for k in oc[:6]: print('   c',k[:230],file=g)
    print(len(L),'functions,',n,'with a different grouping')
