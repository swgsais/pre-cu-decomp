# which object file and calls belong to each paired function of ours. usage: object_selection.py   -> build/obsel.pkl (needed by call_check.py)
# every function in the uninlined objects: file, comdat selection (1 = ordinary function, 2 = inline or template)
import sys,glob,struct,pickle
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0,'tools/python')
def one(fs):
    out=[]
    for f in fs:
        b=open(f,'rb').read(); mach,ns,_,ps,n,op,_=struct.unpack_from('<HHIIIHH',b,0)
        if mach!=0x14c: continue
        sec=[struct.unpack_from('<8sIIIIIIHHI',b,20+op+i*40) for i in range(ns)]; st=ps+n*18; i=0; sel={}
        while i<n:
            nm,v,k,t,c,a=struct.unpack_from('<8sIhHBB',b,ps+i*18)
            if c==3 and a and v==0 and k>0 and k not in sel: sel[k]=b[ps+i*18+18+14]
            elif c in(2,3) and k>0 and sec[k-1][9]&0x20 and (t>>4)==2:
                if nm[:4]==b'\0\0\0\0': o=st+struct.unpack_from('<I',nm,4)[0]; s=b[o:b.index(b'\0',o)]
                else: s=nm.rstrip(b'\0')
                out.append((s.decode('latin1'),f,sel.get(k,0) if sec[k-1][9]&0x1000 else 1,c))
            i+=1+a
    return out
if __name__=='__main__':
    F=sorted(glob.glob('build/ob0/*.obj')); D={}
    with ProcessPoolExecutor(12) as X:
        for l in X.map(one,[F[i::48] for i in range(48)]):
            for s,f,k,c in l: D.setdefault(s,(f.replace('\\','/').split('/')[-1],k,c))
    pickle.dump(D,open('build/obsel.pkl','wb')); import collections; print(len(D),collections.Counter(x[1] for x in D.values()))
