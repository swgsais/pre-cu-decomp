# where a float constant is used on both sides, with the instructions around it:  python tools/python/static_compare/constant_uses.py DLLBASE PAIRS VA=CONST...
import sys,re,os,struct
a=sys.argv; A=a[3:]; sys.argv=a[:3]; exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'float_bodies.py')).read().split("N={int(")[0]); N={int(l[2:10],16):l[11:].strip() for l in open(P)}
def go(im,ba,f,c,w):
    far=f; L=[]
    for x in md.disasm(bytes(im[f-ba:f-ba+16000]),f):
        L.append(x)
        if x.mnemonic[0]=='j' and x.op_str.startswith('0x') and f<=int(x.op_str,16)<f+16000: far=max(far,int(x.op_str,16))
        if x.mnemonic=='int3' or (x.mnemonic.startswith('ret') or x.mnemonic=='jmp') and x.address>=far: break
    T=[]; H=[]
    for i,x in enumerate(L):
        s=x.mnemonic+' '+x.op_str.replace('dword ptr ','').replace('qword ptr ','q')
        m=re.search(r'\[(0x[0-9a-f]+)\]',x.op_str)
        if m and x.mnemonic[0]=='f' and 0<=int(m[1],16)-ba<len(im)-8:
            v=struct.unpack_from('<d' if 'qword' in x.op_str else '<f',im,int(m[1],16)-ba)[0]; s=x.mnemonic+' <%.6g>'%v
            if abs(abs(v)-abs(c))<1e-4*abs(c): H.append(i)
        m=re.search(r'(?:^|, )(0x[0-9a-f]{7,8})$',x.op_str)
        if m and x.mnemonic in('mov','push'):
            v=struct.unpack('<f',struct.pack('<I',int(m[1],16)))[0]
            if abs(abs(v)-abs(c))<1e-4*abs(c): H.append(i); s+=' <%.6g>'%v
        if x.mnemonic=='call' and x.op_str.startswith('0x') and ba!=0x400000: s='call '+I.get(int(x.op_str,16),'?')[:40]
        T.append(s)
    for i in H[:3]: print('  %s %X: '%(w,L[i].address)+'; '.join(T[max(0,i-6):i+7]))
for z in A:
    v,c=z.split('='); v=int(v,16); c=float(c); print('== %08X %s'%(v,N.get(v,'?')[:100])); go(em,eb,v,c,'O')
    if N.get(v) in M: go(dm,db,M[N[v]],c,'C')
