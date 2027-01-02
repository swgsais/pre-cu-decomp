# real extent of every registered function (jumps and jump tables followed up to the next registered start) against the listed size
import csv,bisect,os,pefile,capstone,concurrent.futures as cf,re,sys
B=0x400000
def init():
    global im,md
    im=bytes(pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image()); md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
def table(at,lo,hi):
    out=[]; at-=B
    while 0<at<len(im)-4:
        t=int.from_bytes(im[at:at+4],'little')
        if not lo<=t<hi or len(out)>1000: break
        out.append(t); at+=4
    return out
def flow(a,lim):
    todo=[a]; seen={}
    while todo:
        x=todo.pop()
        while a<=x<lim and x not in seen:
            i=next(md.disasm_lite(im[x-B:x-B+16],x),None)
            if not i: break
            _,n,m,o=i; seen[x]=n if m!='nop' else a-x
            if m[0]=='j' or m=='loop':
                if o.startswith('0x'): todo.append(int(o,16))
                if m=='jmp':
                    k=re.search(r'\*4 \+ 0x([0-9a-f]+)\]',o)
                    if k: todo+=table(int(k[1],16),a,lim)
                    break
            if m in('ret','retn','int3'): break
            x+=n
    return max(k+v for k,v in seen.items())-a if seen else 0
def many(w): return [(a,s,flow(a,l),l) for a,s,l in w]
if __name__=='__main__':
    R=sorted({int(r['va'],16) for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))})
    S={}
    for l in open('data/target/functions.csv'):
        if l.startswith('0x'): r=l.split(','); S[int(r[0],16)]=int(r[1] or 0)
    W=[(a,S.get(a,0),R[i+1] if i+1<len(R) else 0x15dbc9d) for i,a in enumerate(R)]
    with cf.ProcessPoolExecutor(6,initializer=init) as p: res=sum(p.map(many,[W[i:i+1500] for i in range(0,len(W),1500)]),[])
    P={int(l.split()[0],16) for l in open('build/hooks/pairs.txt') if l.startswith('0x')}
    with open('build/function_extent.txt','w') as f:
        for a,s,e,l in res:
            if e!=s: print('%08X %d %d %d %s'%(a,s,e,l-a,'pair' if a in P else '-'),file=f)
    L=[x for x in res if x[2]>x[1]]; M=[x for x in res if x[2]<x[1]]
    print(len(res),'longer',len(L),sum(x[0] in P for x in L),'shorter',len(M),sum(x[0] in P for x in M))
