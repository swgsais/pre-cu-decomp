# code bytes that no registered or listed function reaches: runs of more than 4 bytes that are no filler and no jump table
import csv,os,pefile,capstone,concurrent.futures as cf,re,sys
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
    todo=[a]; seen={}; tab=[]
    while todo:
        x=todo.pop()
        while a<=x<lim and x not in seen:
            i=next(md.disasm_lite(im[x-B:x-B+16],x),None)
            if not i: break
            _,n,m,o=i; seen[x]=n
            if m=='push' or m=='mov':            # handlers and case tables named by number
                for k in re.findall(r'0x([0-9a-f]{6,8})',o):
                    if a<int(k,16)<lim: tab.append((int(k,16),1))
            for k in re.findall(r'(?:\+ |\[)0x([0-9a-f]{6,8})\]',o):
                k=int(k,16)
                if a<k<lim:
                    t=table(k,a,lim); todo+=t if m=='jmp' else []; tab.append((k,4*len(t) or 1))
            if m[0]=='j' or m=='loop':
                if o.startswith('0x'): todo.append(int(o,16))
                if m=='jmp': break
            if m in('ret','retn','int3'): break
            x+=n
    return list(seen.items())+tab
def many(w):
    out=[]
    for a,l in w:
        s=sorted(flow(a,l)); end=a; 
        gaps=[]
        for x,n in s+[(l,0)]:
            if x>end:
                g=im[end-B:x-B]
                if g.strip(b'\x90\xcc'): gaps.append((end,x-end,g[:24].hex()))
            end=max(end,x+n)
        out+=[(a,)+g for g in gaps]
    return out
if __name__=='__main__':
    R={int(l[2:10],16) for f in ('symbols/functions.csv','data/target/functions.csv') for l in open(f,encoding='utf-8') if l.startswith('0x')}
    exec('pass')
    R=sorted(R); W=[(a,R[i+1] if i+1<len(R) else 0x15dbc9d) for i,a in enumerate(R)]
    with cf.ProcessPoolExecutor(6,initializer=init) as p: res=sum(p.map(many,[W[i:i+1500] for i in range(0,len(W),1500)]),[])
    res=[r for r in res if r[2]>4]
    with open('build/unreached_code.txt','w') as f:
        for r in res: print('%08X gap %08X %d %s'%r,file=f)
    print(len(res),'game',sum(r[1]<0x131d240 for r in res),sum(r[2] for r in res if r[1]<0x131d240))
