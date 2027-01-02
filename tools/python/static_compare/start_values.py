# initial values: original against copy after the start-up routines. python tools/python/static_compare/start_values.py run|cmp   (bind.txt: our RVA, size, original address)
import sys,os,struct,subprocess
R='build/glob'
def cmp_():
    o=open(R+'.org','rb').read(); c=open(R+'.cpy','rb').read(); N={}
    for l in open('build/gnames.tsv',encoding='utf-8'):
        p=l.rstrip('\n').split('\t'); N[int(p[0],16)]=p[1]
    rows=[]; n=0
    for l in open('build/hooks/bind.txt'):
        a,s,v=l.split(); a=int(a,16)-0x1000; s=int(s,16); v=int(v,16)
        if not 0x15DC000<=v<0x19BD000-s: continue
        x=o[v-0x15DC000:v-0x15DC000+s]; y=c[a:a+s]; n+=1
        if x==y: continue
        bad=[]
        for i in range(0,len(x)-3,4):
            p,q=struct.unpack_from('<I',x,i)[0],struct.unpack_from('<I',y,i)[0]
            if p==q: continue
            ptr=lambda w: 0x401000<=w<0x10000000 or 0x50000000<=w<0x60000000
            if ptr(p) and ptr(q): continue
            bad.append((i,p,q))
        if len(x)%4:
            i=len(x)&~3
            if x[i:]!=y[i:]: bad.append((i,int.from_bytes(x[i:],'little'),int.from_bytes(y[i:],'little')))
        if bad: rows.append((v,s,bad))
    f=lambda w:'%.6g'%struct.unpack('<f',struct.pack('<I',w))[0] if 0x30000000<=(w&0x7fffffff)<0x50000000 else '%X'%w
    for v,s,b in rows: print('%08X %d %s: %s'%(v,s,N.get(v,'?')[:80],' '.join('+%X:%s/%s'%(i,f(p),f(q)) for i,p,q in b[:5])))
    print(n,len(rows),file=sys.stderr)
cmp_()
