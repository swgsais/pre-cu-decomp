# both bodies of functions, float view: compact instruction lists (original, then the DLL given)
#   python tools/python/static_compare/float_bodies.py DLLBASE PAIRS VA... [-w N]
import re,sys,capstone,pefile,os
md=capstone.Cs(3,4)
R,P=sys.argv[1:3]; want=[a for a in sys.argv[3:] if a[0]!='-']
W=int(next((a[2:] for a in sys.argv[3:] if a[:2]=='-w'),1400))
ei=pefile.PE(os.environ['SWG_EXE'],fast_load=True); eb=0x400000; em=ei.get_memory_mapped_image()
dl=pefile.PE(R+'.dll',fast_load=True); dm=dl.get_memory_mapped_image(); db=dl.OPTIONAL_HEADER.ImageBase
M={};I={}
for l in open(R+'.map',encoding='latin1'):
    m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m: M.setdefault(m[1],int(m[2],16)); I.setdefault(int(m[2],16),m[1])
N={int(l[2:10],16):l[11:].strip() for l in open(P)}
import struct
def body(img,ba,a):
    far=a; out=[]
    for x in md.disasm(bytes(img[a-ba:a-ba+12000]),a):
        out.append(x)
        if x.mnemonic[0]=='j' and x.op_str.startswith('0x') and a<=int(x.op_str,16)<a+12000: far=max(far,int(x.op_str,16))
        if (x.mnemonic.startswith('ret') or x.mnemonic=='jmp') and x.address>=far: break
        if x.mnemonic in('int3',): break
    return out
def num(img,ba,x):
    def r(m):
        a=int(m[1],16); k='<d' if 'qword' in x.op_str else '<f'
        if not (ba+0x1000<=a<ba+len(img)-8): return m[0]
        v=struct.unpack(k,bytes(img[a-ba:a-ba+struct.calcsize(k)]))[0]
        return '[%x=%.9g]'%(a,v)
    return re.sub(r'\[0x([0-9a-f]{6,8})\]',r,x.op_str)
def show(img,ba,a,names):
    o=[]
    for x in body(img,ba,a):
        s=x.op_str
        if x.mnemonic=='call' and s.startswith('0x'): s='<%s>'%names(int(s,16))
        elif x.mnemonic[0]=='f' or 'xmm' in s: s=num(img,ba,x)
        s=s.replace('dword ptr ','').replace('qword ptr ','q')
        if x.mnemonic in('push','pop') and not s[:1].isdigit() and s[:1]!='[' : continue
        o.append((x.mnemonic+' '+s).strip())
    return '; '.join(o)
for v in want:
    a=int(v,16); s=N.get(a,'?'); print('==',v,s[:90])
    print(' O',show(em,eb,a,lambda t:N.get(t,'%X'%t)[:30])[:W])
    if s in M: print(' C',show(dm,db,M[s],lambda t:I.get(t,'%X'%t)[:30])[:W])
