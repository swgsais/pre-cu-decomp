# the float comparisons of a function on both sides:  python tools/python/static_compare/float_compares_show.py DLLBASE PAIRS VA...
import sys,re,struct,capstone,pefile
b,p=sys.argv[1:3]; sys.argv=['x','build/../'+sys.argv[0],b+'.dll',b+'.map',p]+sys.argv[3:]
import os
VA=sys.argv[5:]; EXE=os.environ['SWG_EXE']; im={}
for w,f in((0,EXE),(1,b+'.dll')):
    pe=pefile.PE(f,fast_load=True); im[w]=(bytes(pe.get_memory_mapped_image()),pe.OPTIONAL_HEADER.ImageBase)
at={}
for l in open(b+'.map',encoding='latin1'):
    m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m: at.setdefault(m[1],int(m[2],16))
P={l[2:10].upper():l[11:].strip() for l in open(p)}; md=capstone.Cs(3,4)
def const(w,x):
    m=re.search(r'(dword|qword) ptr \[(0x[0-9a-f]+)\]',x.op_str)
    if not m: return x.op_str.replace('dword ptr ','')
    a=int(m[2],16)-im[w][1]
    if 0<=a<len(im[w][0])-8:
        v=struct.unpack('<f' if m[1]=='dword' else '<d',im[w][0][a:a+(4 if m[1]=='dword' else 8)])[0]; return '[%.6g]'%v
    return x.op_str
def body(w,f):
    I,base=im[w]; far=f; L=[]; out=[]
    for x in md.disasm(I[f-base:f-base+16000],f):
        o=x.mnemonic; L.append(x)
        if o[0]=='j' and x.op_str.startswith('0x') and f<=int(x.op_str,16)<f+16000: far=max(far,int(x.op_str,16))
        if o=='int3' or (o.startswith('ret') or o=='jmp') and x.address>=far: break
    for i,x in enumerate(L):
        if x.mnemonic.startswith(('fcom','fucom','ftst')):
            c=[y.mnemonic+' '+const(w,y) for y in L[max(0,i-4):i] if y.mnemonic[0]=='f' and y.mnemonic!='fnstsw']
            t=[y.op_str.split(', ')[1]+' '+L[L.index(y)+1].mnemonic for y in L[i:i+9] if y.mnemonic=='test' and y.op_str.startswith('ah')][:1]
            out.append('%X {%s} %s %s | %s'%(x.address&0xffffff,'; '.join(c[-3:]),x.mnemonic,const(w,x),' '.join(t)))
    return out
for v in VA:
    s=P[v]; print('==',v,s[:80])
    A=body(0,int(v,16)); B=body(1,at[s])
    for i in range(max(len(A),len(B))): print('  %-74s # %s'%((A[i] if i<len(A) else '')[:74],(B[i] if i<len(B) else '')[:90]))
