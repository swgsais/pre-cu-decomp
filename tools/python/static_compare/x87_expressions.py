# float expressions a function stores, read from x87 code by symbolic execution along one path (and its calls as opaque values)
#   python tools/python/static_compare/x87_expressions.py DLLBASE PAIRS VA[:path] ...    path = string of T/N per conditional jump (default N)
import os
import sys,re,capstone,pefile,struct
from capstone.x86 import *
DB,PAIRS=sys.argv[1:3]; EXE=os.environ['SWG_EXE']
P={l[2:10].upper():l[11:].strip() for l in open(PAIRS)}
at={};rv={}
for l in open(DB+'.map',encoding='latin1'):
    m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m: at.setdefault(m[1],int(m[2],16)); rv.setdefault(int(m[2],16),m[1])
md=capstone.Cs(3,4); md.detail=True
def img(p):
    q=pefile.PE(p,fast_load=True); return bytes(q.get_memory_mapped_image()),q.OPTIONAL_HEADER.ImageBase,[(s.Name.strip(b'\0'),s.VirtualAddress,s.Misc_VirtualSize) for s in q.sections]
I=[img(EXE),img(DB+'.dll')]
ON={int(k,16):v for k,v in P.items()}
def fname(w,a): return (rv.get(a) if w else ON.get(a)) or '%X'%a
def short(n):
    m=re.match(r'\?\??([\w$?]+)@([\w$]*)',n); return (m[2]+'::'+m[1]) if m and m[2] else n[:24]
def add(a,b,s='+'):
    if len(a)+len(b)>1500: return 'BIG%d'%(len(a)*7907%9967)
    if s=='+':
        x,y=sorted((a,b)); return '(%s + %s)'%(x,y)
    return '(%s - %s)'%(a,b)
def mul(a,b):
    if len(a)+len(b)>1500: return 'BIG%d'%(len(a)*7919%9973)
    x,y=sorted((a,b)); return '%s*%s'%(x,y)
def run(w,f,path):
    im,base,sec=I[w]; ro=[(base+v,base+v+n) for s,v,n in sec if s==b'.rdata']
    R={'ecx':'t','eax':'eax0','edx':'edx0','ebx':'ebx0','esi':'esi0','edi':'edi0','ebp':'ebp0','esp':('S',0)}; M={}; S=[]; out=[]; path=list(path); pc=f; n=0; calls=0; cmpv=None
    def addr(x,o):
        b=x.reg_name(o.mem.base) if o.mem.base else None; i=x.reg_name(o.mem.index) if o.mem.index else None
        v=R.get(b) if b else ''
        d=o.mem.disp
        if isinstance(v,tuple): return ('S',v[1]+d) if not i else ('?',str(v[1]+d)+str(R.get(i)))
        if b is None and i is None: return ('G',d&0xffffffff)
        s=v
        m=re.match(r'^(.*)\+(-?\d+)$',s)
        if m: s=m[1]; d+=int(m[2])
        if i: s+='+%s*%d'%(R.get(i),o.mem.scale)
        return ('P',s,d)
    def nm(a):
        if a[0]=='S':
            return 'a%d'%(a[1]//4) if a[1]>0 else 'loc%X'%(-a[1])
        if a[0]=='P': return '%s.%X'%(a[1],a[2]) if a[2]>=0 else '%s.-%X'%(a[1],-a[2])
        if a[0]=='G': return 'g%X'%a[1]
        return 'm'+str(a[1])
    def ld(a,q=False):
        if a in M: return M[a]
        if a[0]=='G' and any(x<=a[1]<y for x,y in ro):
            o=a[1]-base; return '%.9g'%(struct.unpack('<d',im[o:o+8])[0] if q else struct.unpack('<f',im[o:o+4])[0])
        return nm(a)
    while n<1500:
        x=next(md.disasm(im[pc-base:pc-base+16],pc)); n+=1; o=x.mnemonic; ops=x.operands; nx=pc+x.size
        def opv(k):
            p=ops[k]
            if p.type==X86_OP_REG: return R.get(x.reg_name(p.reg))
            if p.type==X86_OP_IMM: return str(p.imm)
            return ld(addr(x,p))
        def st(k=-1):
            m=re.findall(r'st\((\d)\)',x.op_str); return [int(i) for i in m] or ([0] if 'st' in x.op_str else [])
        try:
            if o=='mov' or o in('movzx','movsx'):
                v=opv(1)
                if ops[0].type==X86_OP_REG: R[x.reg_name(ops[0].reg)]=v
                else:
                    a=addr(x,ops[0]); M[a]=v
                    if a[0]!='S' and isinstance(v,str) and ('*' in v or '(' in v): out.append('%s = %s'%(nm(a),v))
            elif o=='lea':
                a=addr(x,ops[1]); R[x.reg_name(ops[0].reg)]=a if a[0]=='S' else ('%s+%d'%(a[1],a[2]) if a[0]=='P' else str(a))
            elif o in('sub','add') and ops[0].type==X86_OP_REG and ops[1].type==X86_OP_IMM:
                r=x.reg_name(ops[0].reg); v=R.get(r); d=ops[1].imm*(1 if o=='add' else -1)
                if isinstance(v,tuple): R[r]=('S',v[1]+d)
                elif v:
                    m=re.match(r'^(.*)\+(-?\d+)$',v); R[r]='%s+%d'%(m[1],int(m[2])+d) if m else '%s+%d'%(v,d)
            elif o=='push': v=opv(0); R['esp']=('S',R['esp'][1]-4); M[R['esp']]=v
            elif o=='pop': R[x.reg_name(ops[0].reg)]=M.get(R['esp'],'?'); R['esp']=('S',R['esp'][1]+4)
            elif o=='xor' and x.op_str.split(', ')[0]==x.op_str.split(', ')[1]: R[x.reg_name(ops[0].reg)]='0'
            elif o=='call':
                t=ops[0].imm if ops[0].type==X86_OP_IMM else None; calls+=1; nn=short(fname(w,t)) if t else 'call['+x.op_str+']'
                al=[M.get(('S',R['esp'][1]+4*i),'?') for i in range(4)]
                out.append('call%d %s this=%s args=%s'%(calls,nn,R['ecx'],' , '.join(str(q)[:60] for q in al)))
                name=fname(w,t) if t else ''
                if 'sqrt' in name.lower(): S[0]='sqrt(%s)'%S[0]
                elif 'ftol' in name or t==0x131E27C: R['eax']='int(%s)'%S.pop(0)
                else:
                    m=re.search(r'@@([QAIUEMSYBV]+)([^@]*)',name)
                    R['eax']='r%d'%calls; R['ecx']='ecx%d'%calls; R['edx']='edx%d'%calls
                    if re.search(r'@@(?:[QUAMIE]{1,2}[BA]E|[SY]A)(?:\?B)?M',name): S.insert(0,'f%d'%calls)
                    # callee clean-up of a member function: guess from the code
                    if t:
                        for y in md.disasm(im[t-base:t-base+6000],t):
                            if y.mnemonic.startswith('ret'):
                                if y.op_str: R['esp']=('S',R['esp'][1]+int(y.op_str,0))
                                break
            elif o.startswith('ret'): break
            elif o=='jmp':
                if ops[0].type==X86_OP_IMM: nx=ops[0].imm
                else: out.append('jmp '+x.op_str); break
            elif o[0]=='j':
                c=path.pop(0) if path else 'N'; out.append('%s %X %s [%s]'%(o,pc,'taken' if c=='T' else 'not taken',cmpv)); cmpv=None
                if c=='T': nx=ops[0].imm
            elif o in('fld','fild'):
                S.insert(0,S[st()[0]] if 'st' in x.op_str else (('int ' if o=='fild' else '')+str(ld(addr(x,ops[0]),ops[0].size==8))))
            elif o=='fld1': S.insert(0,'1')
            elif o=='fldz': S.insert(0,'0')
            elif o in('fst','fstp'):
                if 'st' in x.op_str: S[st()[0]]=S[0]
                else:
                    a=addr(x,ops[0]); v=S[0]; M[a]=v
                    if a[0]!='S' or ' + ' in v or ' - ' in v or '*' in v: out.append('%s = %s'%(nm(a),v))
                    if a[0]=='S' and len(v)>40: M[a]=nm(a)
                if o=='fstp': S.pop(0)
            elif o=='fxch': k=(st() or [1])[-1]; S[0],S[k]=S[k],S[0]
            elif o=='fchs': S[0]='-'+S[0]
            elif o in('fabs','fsqrt','fsin','fcos'): S[0]='%s(%s)'%(o[1:],S[0])
            elif o=='fptan': S[0]='tan(%s)'%S[0]; S.insert(0,'1')
            elif o=='fpatan': S[1]='atan(%s / %s)'%(S[1],S[0]); S.pop(0)
            elif re.match(r'f(i?)(add|sub|subr|mul|div|divr)p?$',o):
                k=re.match(r'f(i?)(add|subr|sub|mul|divr|div)(p?)$',o); op=k[2]; l=st()
                if 'st' not in x.op_str and ops and ops[0].type==X86_OP_MEM: d=0; a=S[0]; b=('int ' if k[1] else '')+str(ld(addr(x,ops[0]),ops[0].size==8))
                elif k[3]: d=(l or [1])[0]; a=S[d]; b=S[0]
                else:
                    if len(l)==2: d=l[0]; a=S[d]; b=S[l[1]]
                    elif x.op_str.startswith('st(') and ', st(0)' in x.op_str: d=l[0]; a=S[d]; b=S[0]
                    else: d=0; a=S[0]; b=S[l[0] if l else 1]
                v={'add':lambda:add(a,b),'sub':lambda:add(a,b,'-'),'subr':lambda:add(b,a,'-'),'mul':lambda:mul(a,b),'div':lambda:'(%s / %s)'%(a,b),'divr':lambda:'(%s / %s)'%(b,a)}[op]()
                S[d]=v
                if k[3]: S.pop(0)
            elif re.match(r'fu?i?comi?p*$',o) or o in('fcompp','fucompp'):
                b=(S[st()[-1] if st() else 1]) if 'st' in x.op_str or not ops else ld(addr(x,ops[0]),ops[0].size==8); cmpv='%s ? %s'%(S[0],b)
                for _ in range(o.count('p')-(1 if 'comp' in o and False else 0)):
                    S.pop(0)
            elif o.startswith('rep'): out.append('%s edi=%s esi=%s'%(x.mnemonic+' '+x.op_str[:5],R['edi'],R['esi']))
        except Exception as e: out.append('? %X %s %s (%s)'%(pc,o,x.op_str,e))
        pc=nx
    if S: out.append('st0 = '+S[0])
    return out
if __name__=='__main__':
    for a in sys.argv[3:]:
        v,_,p=a.partition(':'); po,_,pc_=p.partition('/'); v=v.upper().zfill(8); s=P[v]; print('==',v,s[:80])
        for t in run(0,int(v,16),po): print('  O',t[:330])
        for t in run(1,at[s],pc_ or po): print('  C',t[:330])
