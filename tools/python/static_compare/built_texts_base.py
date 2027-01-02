# string constructions per function body: call sites of string constructors plus length checks, ours against the original. EXE DLL MAP PAIRS
import os
import sys,re
src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'texts.py')).read().split("\nif __name__=='__main__':")[0]
exec(src)
B='?$basic_string@'
def strctor(s):
    return (s.startswith('??0'+B) or s.startswith('??$_M_range_initialize@') or '_M_range_initialize@' in s or '__stl_throw_length_error' in s
        or s.startswith('?narrowToWide@') or s.startswith('?wideToNarrow@') or s.startswith('??$?H') and B in s or s.startswith('?_M_allocate_block@?$_String_base@') or '_M_terminate_string@' in s and 0)
K={}
def kinds(w):
    if w in K: return K[w]
    M=set()
    if w:
        for l in open(MAP,errors='replace'):
            m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})',l)
            if m and strctor(m[1]): M.add(int(m[2],16))
    else:
        from ovl import load as L2
        for a,s in L2()[2].items():
            if strctor(s): M.add(a)
        M.add(0x12EB5D0)
    K[w]=M; return M
def count(w,f):
    walk(w,f); im,base,hi,md,memo=G[w]; M=kinds(w); n=0; seen=set(); todo=[f]; last8=False
    while todo:
        a=todo.pop()
        while a not in seen and base<=a<hi and len(seen)<8000:
            x=next(md.disasm(im[a-base:a-base+16],a,1),None)
            if x is None: break
            seen.add(a); op=x.mnemonic; o=x.operands
            if op.startswith('ret') or op in('int3','hlt'): break
            if op=='call' and o[0].type==x86.X86_OP_IMM and (o[0].imm&0xffffffff) in M: n+=1
            if not w and op=='call' and o[0].type==x86.X86_OP_IMM and (o[0].imm&0xffffffff) in (0x12EA770,0x409B90) and last8: n+=1
            if op=='push': last8=o[0].type!=x86.X86_OP_IMM or o[0].imm in(8,16)
            elif op=='call': last8=False
            if op[0]=='j':
                if o[0].type==x86.X86_OP_IMM:
                    t=o[0].imm&0xffffffff
                    if op=='jmp' and not f-0x2000<t<f+0x8000: break
                    todo.append(t)
                elif o[0].type==x86.X86_OP_MEM and o[0].mem.index and o[0].mem.scale==4 and not o[0].mem.base:
                    q=o[0].mem.disp&0xffffffff
                    for k in range(300):
                        d=struct.unpack('<I',im[q-base+4*k:q-base+4*k+4])[0]
                        if not f<=d<f+0x8000: break
                        todo.append(d)
                if op=='jmp': break
            a=x.address+x.size
    return n
def one4(L): 
    R=[]
    for v,c,s in L:
        o=count(0,v); n=count(1,c)
        if o!=n: R.append((n-o,o,n,v,s))
    return R
if __name__=='__main__':
    sym={}
    for l in open(MAP,errors='replace'):
        m=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})',l)
        if m: sym.setdefault(m[1],int(m[2],16))
    L=[]
    for l in open(PAIRS):
        p=l.split()
        if len(p)>=2 and p[1] in sym and not p[1].startswith('??$') and '@_STL@@' not in p[1][-60:] : L.append((int(p[0],16),sym[p[1]],p[1]))
    Q=[L[i::N*8] for i in range(N*8)]
    with concurrent.futures.ProcessPoolExecutor(N) as ex: R=sorted(sum(ex.map(one4,Q),[]),reverse=True)
    with open('build/built_texts_base.txt','w') as f:
        for d,o,n,v,s in R: f.write('%d\t%d\t%d\t%08X\t%s\n'%(d,o,n,v,sh(s)))
    import collections
    print(len(L),len(R),sorted(collections.Counter(r[0] for r in R).items()))
