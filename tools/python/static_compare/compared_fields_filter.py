# f361 refined: an offset compared on one side is explained when the other side compares small offsets from an address inside the object (sub-object passed or kept in a register)
import os
import re,sys,subprocess
import importlib.util
sys.argv=['x','%s'%sys.argv[1],'build/recomp_stl/Release/swgrecomp.dll','build/recomp_stl/Release/swgrecomp.map','build/hooks/pairs.txt','3']
s=importlib.util.spec_from_file_location('m',os.path.join(os.path.dirname(os.path.abspath(__file__)),'compared_fields.py')); m=importlib.util.module_from_spec(s); s.loader.exec_module(m)
import capstone
from capstone import x86
def leas(w,f):
    im,base,hi,md,memo=m.G[w]; L=set(); seen=set(); todo=[f]
    while todo:
        a=todo.pop()
        while a not in seen and base<=a<hi and len(seen)<6000:
            x=next(md.disasm(im[a-base:a-base+16],a,1),None)
            if x is None: break
            seen.add(a); op=x.mnemonic; o=x.operands
            if op.startswith('ret') or op=='int3': break
            if op[0]=='j':
                if o[0].type==x86.X86_OP_IMM and f-0x2000<(o[0].imm&0xffffffff)<f+0x4000: todo.append(o[0].imm&0xffffffff)
                if op=='jmp':
                    if o[0].type==x86.X86_OP_MEM and o[0].mem.scale==4:
                        q=o[0].mem.disp&0xffffffff
                        for k in range(300):
                            d=m.struct.unpack('<I',im[q-base+4*k:q-base+4*k+4])[0]
                            if not f<=d<f+0x4000: break
                            todo.append(d)
                    break
            elif op=='lea' and o[1].mem.base not in m.STK: L.add(o[1].mem.disp)
            elif op in('add','sub') and o[1].type==x86.X86_OP_IMM: L.add(o[1].imm if op=='add' else -o[1].imm)
            elif op=='mov' and o[1].type==x86.X86_OP_MEM and o[1].mem.base not in m.STK: L.add(o[1].mem.disp) if 0 else None
            a=x.address+x.size
    return L
sym={}
for l in open(m.MAP,errors='replace'):
    k=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})',l)
    if k: sym.setdefault(k[1],int(k[2],16))
P={}
for l in open(m.PAIRS):
    p=l.split()
    if len(p)>1 and p[1] in sym: P[int(p[0],16)]=(sym[p[1]],p[1])
m.G[0]=m.load(0); m.G[1]=m.load(1); n=0
out=open('build/compared_fields_filter.txt','w')
for l in open('build/compared_fields.txt'):
    v,r,s=l.rstrip('\n').split('\t'); a=int(v,16); c=P[a][0]
    if '?$' in s.split('@')[0] or s.startswith('??$') or re.match(r'\?+[\w_]+@\?\$',s): continue
    R=[]
    for part in r.split(' | '):
        side,x=part.split(' ',1); x=[int(y,16) for y in x.split(',')]
        w,g=(1,c) if side=='orig' else (0,a)
        have=m.reach(w,g,3); lw=leas(w,g)
        for h in list(m.walk(w,g)[2])[:40]: lw|=leas(w,h)
        own=leas(1-w,a if side=='orig' else c)
        z=[]
        for y in x:
            if any(0<=y-b<0x200 and (y-b) in have for b in lw if b): continue
            if any((y+b) in have for b in own if b): continue
            z.append(y)
        if z: R.append(side+' '+','.join('%X'%y for y in z))
    if R: n+=1; out.write('%s\t%s\t%s\n'%(v,' | '.join(R),s))
print(n)
