#!/usr/bin/env python3
"""Static check: which hooks can reach a trap stub (a call to a symbol nobody defines), or a
C runtime function that fails without runtime start-up (data/recomp/crt_unsafe.txt, `crt:` rows)?
It also reports a call the linker left without a target: the DLL links with /FORCE:UNRESOLVED,
so a symbol that got no stub (a C import, a GUID) ends as a call or an indirect call to an
address outside the image (`unresolved at link` rows).

Follows direct calls from each hook replacement through functions that have no pair, and
stops at functions that jump back to the original (build/hooks/rev.txt, hook_rev_list.py).
Writes build/hooks/trap_stl.tsv with one `shifted` row per hook that reaches a trap.

usage: hook_trap_check.py [n]   (run from the repository root; n = how many traps to print)
"""
import sys,re,struct,collections
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
d=open('build/recomp_stl/Release/swgrecomp.dll','rb').read()
pe=struct.unpack_from('<I',d,0x3c)[0]; ns=struct.unpack_from('<H',d,pe+6)[0]; so=pe+24+struct.unpack_from('<H',d,pe+20)[0]
S=[struct.unpack_from('<IIII',d,so+i*40+8) for i in range(ns)]
def off(a):
    r=a-0x10000000
    for vs,va,rs,ro in S:
        if va<=r<va+max(vs,rs): return ro+r-va
IMGEND=0x10000000+max(va+max(vs,rs) for vs,va,rs,ro in S)
M=[]; ST=set(); RT=set()   # RT: functions of the DLL's own C runtime; the walk does not enter them
for l in open('build/recomp_stl/Release/swgrecomp.map',errors='replace'):
    m=re.match(r' (\d{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8}) ',l)
    if m and m[1]=='0001': M.append((int(m[3],16),m[2]))
    if m and m[1]=='0001' and l.rstrip().endswith('hooks_table.obj'): ST.add(int(m[3],16))
    if m and m[1]=='0001' and re.search(r' (libucrt|LIBCMT|libvcruntime|libcpmt)[^ :]*:\S+\s*$',l): RT.add(int(m[3],16))
M=sorted(set(M)); A=[a for a,_ in M]; N=collections.defaultdict(list)
for a,n in M: N[a].append(n)
B={n:a for a,n in M}
U=sorted(set(A)); nxt={a:(U[i+1] if i+1<len(U) else a+16) for i,a in enumerate(U)}
def trap(a):
    o=off(a); return a in ST and o is not None and d[o]==0x68 and d[o+5]==0xE8 and d[o+10]==0xCC   # ST: stubs from hooks_table.obj
md=Cs(CS_ARCH_X86,CS_MODE_32); C={}
def calls(a):
    if a in C: return C[a]
    o=off(a); r=set()
    if o is not None:
        for ins in md.disasm(d[o:o+min(nxt.get(a,a+16)-a,20000)],a):
            if ins.mnemonic in('call','jmp') and ins.op_str.startswith('0x'):
                t=int(ins.op_str,16)
                if t in nxt: r.add(t)
                elif a not in ST and not 0x10000000<=t<IMGEND: r.add(-1)   # /FORCE:UNRESOLVED left this call without a target
            elif ins.mnemonic in('call','jmp'):
                m=re.match(r'dword ptr \[(0x[0-9a-f]+|\d+)\]$',ins.op_str)
                if m and a not in ST and not 0x10000000<=int(m[1],0)<IMGEND: r.add(-1)   # an import pointer that was never resolved
    C[a]=r; return r
CRT={l.strip() for l in open('data/recomp/crt_unsafe.txt') if l.strip() and not l.startswith('#')}
CRT-={l.split()[0] for l in open('data/recomp/crt_bind.tsv') if l.strip() and not l.startswith('#')}  # these jump to the original's runtime
REV={0x10000000+int(l.split()[0],16) for l in open('build/hooks/rev.txt')} if __import__('os').path.exists('build/hooks/rev.txt') else set()
out=collections.defaultdict(list)
for l in open('build/hooks/hooks_symbols.txt'):
    va,sym=l.split()[:2]
    if sym not in B: continue
    seen={B[sym]}; fr=[B[sym]]
    while fr:
        nf=[]
        for f in fr:
            for t in calls(f):
                if t==-1: out['unresolved at link, in '+N[f][0]].append(va)
                elif trap(t): out[N[t][0]].append(va)
                elif CRT.intersection(N[t]): out['crt:'+N[t][0]].append(va)
                elif t not in seen and t not in REV and t not in RT: seen.add(t); nf.append(t)
        fr=nf
for k,v in sorted(out.items(),key=lambda x:-len(x[1]))[:int(sys.argv[1]) if len(sys.argv)>1 else 0]: print(len(set(v)),k[:110],' '.join(sorted(set(v))[:4]))
import csv
R={r[0].upper():r[1] for r in csv.reader(open('symbols/functions.csv',encoding='utf-8'))}
H=collections.defaultdict(list)
for k,v in out.items():
    for x in set(v): H[x].append(k)
open('build/hooks/trap_stl.tsv','w').write('verdict\tva\tname\ttraps\n'+''.join('shifted\t%s\t%s\t%s\n'%(x,R.get(x.upper().replace('0X','0X'),R.get('0X'+x[2:].upper(),'')),' '.join(t[:60] for t in ts)) for x,ts in sorted(H.items())))
print('traps reached',len(out),'hooks',len({x for v in out.values() for x in v}))
