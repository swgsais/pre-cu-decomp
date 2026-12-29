"""Element size used by every matched vector/allocator function: original against ours. A wrong element type shows here.
Usage: SWG_EXE=<original exe> python tools/python/hook_stride_check.py   (after a link)"""
import re,sys,collections,csv,pefile,capstone,glob,os
sys.path.insert(0,'tools/python'); from difftest import load_pairs,full
md=capstone.Cs(3,4)
OI=pefile.PE(os.environ["SWG_EXE"],fast_load=True).get_memory_mapped_image()
def body(im,rva,cap=900):
    # instructions of one function: ends at a ret or jmp that no earlier branch jumps over
    far=rva
    for x in md.disasm(bytes(im[rva:rva+cap]),rva):
        yield x
        if x.mnemonic[0]=='j' and x.op_str.startswith('0x'):
            t=int(x.op_str,16)
            if x.mnemonic!='jmp' or rva<=t<rva+cap and t-x.address<200: far=max(far,t) if t-rva<cap else far
        if x.mnemonic in('ret','jmp') and x.address+x.size>far: return
def sizes(im,rva):
    z=set(); last=None; sar=None; n=0; M=None
    for x in body(im,rva):
        n+=1; op=x.op_str
        if x.mnemonic=='mov' and re.search(r', 0x[0-9a-f]{7,8}$',op):
            c=int(op.split(', ')[1],16)
            if c>0x10000000: M=c
        m=re.match(r'\w+, (0x[0-9a-f]+|\d+)$',op)
        if x.mnemonic=='sar' and m:
            k=int(m[1],0)
            if M:
                if k<12: z.add(round(2**(32+k)/M)); M=None
            else: sar=(op.split(',')[0],k)
        elif x.mnemonic in('shl',) and m and sar and int(m[1],0)==sar[1]: z.add(1<<sar[1]); sar=None
        elif x.mnemonic=='and' and m:
            c=int(m[1],0)
            if c>=0xffff0000 and not op.startswith('esp'): 
                q=(1<<32)-c
                if q&(q-1)==0 and q>=4: z.add(q)
        last=x.mnemonic
    return z
if __name__=='__main__':
    P=load_pairs(); live={l.strip() for l in open('data/recomp/hook_allow.txt')}
    d=pefile.PE('build/recomp_stl/Release/swgrecomp.dll',fast_load=True); B=d.OPTIONAL_HEADER.ImageBase; NI=d.get_memory_mapped_image(); A={}; N={}
    for l in open('build/recomp_stl/Release/swgrecomp.map',encoding='latin1'):
        m=re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
        if m: A.setdefault(m[1],int(m[2],16)); N.setdefault(int(m[2],16),m[1])
    ev={r['va'][2:]:r for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))}
    HEAVY=re.compile(r'^\?(?:[^@]*@)?(?:\?[0-9A-Z_]{1,2})?\?\$(vector|_Vector_base|allocator)@')
    def calls(im,rva):
        for x in body(im,rva):
            if x.mnemonic in('call','jmp') and x.op_str.startswith('0x'): yield int(x.op_str,16)
    c=collections.Counter(); out=[]
    for v,u in P.items():
        if not HEAVY.match(u) or u not in A: continue
        a=sizes(OI,int(v,16)-0x400000); r=A[u]-B; b=sizes(NI,r)
        for t in calls(NI,r):
            n=N.get(t+B,'')
            if '_Vector_base@' in n or '?$allocator@' in n: b|=sizes(NI,t)
        k='no size' if not a or not b else 'same' if a&b else 'differs'
        c[k,'live' if v in live else '-']+=1
        if k=='differs': out.append((v,'live' if v in live else '-',sorted(a),sorted(b),full(u)[:110],ev[v]['evidence'][-60:]))
    print(c)
    for o in out: print(*o)
