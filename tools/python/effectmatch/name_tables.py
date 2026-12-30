"""Number and name pairs that a table filling function writes, original against ours. usage: name_tables.py VA [stack slot]. A `number differs` row is a hint: check it in the disassembly. Needs $SWG_EXE."""
import os,sys,re,capstone,pefile,bisect
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
O=pefile.PE(os.environ['SWG_EXE'],fast_load=True); D=pefile.PE('build/dt/dll/swgrecomp.dll',fast_load=True)
mo,mdl=O.get_memory_mapped_image(),D.get_memory_mapped_image(); bd=D.OPTIONAL_HEADER.ImageBase
def text(m,base,a):
    a-=base
    if not 0x1000<=a<len(m): return None
    e=m.find(b'\0',a,a+80)
    if e<=a: return None
    s=m[a:e]
    return s.decode() if all(32<=c<127 for c in s) else None
def seq(m,base,lo,hi,slot=''):
    out=[]; num=None; pend=None
    for a,n,mn,op in md.disasm_lite(bytes(m[lo-base:hi-base]),lo):
        for x in re.findall(r'(?<![\w+-] )\b0x[0-9a-f]+|\b\d+\b',op.split(', ')[-1] if mn in('mov','push') else ''):
            v=int(x,0); s=text(m,base,v) if v>0x10000 else None
            if s and len(s)>1: out.append((num,s)); late=len(out)-1 if slot and mn=='push' and num!=out[-2][0:1] else None; pend=late if late is not None and (len(out)<2 or out[-2][1]!=s) else None
            elif mn=='mov' and '[ebp' in op.split(', ')[0] and '[ebp - 4]' not in op and slot in op:
                num=v
                if pend is not None: out[pend]=(v,out[pend][1]); pend=None
    return out
import csv
starts=sorted(int(r[0],16) for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')) if r[0].startswith('0x'))
va=int(sys.argv[1],16); end=starts[bisect.bisect_right(starts,va)]
sym=[l.split()[1] for l in open('build/hooks/pairs.txt') if int(l.split()[0],16)==va][0]
at=[]
for l in open('build/dt/dll/swgrecomp.map',encoding='latin1'):
    q=re.match(r'\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if q: at.append((int(q[2],16),q[1]))
at.sort(); i=[k for k,x in enumerate(at) if x[1]==sym][0]; lo=at[i][0]; hi=next(x[0] for x in at[i:] if x[0]>lo)
def one(l):
    r=[]
    for n,s in l:
        if r and r[-1][1]==s: continue
        r.append((n,s))
    return r
a,b=one(seq(mo,0x400000,va,end,(sys.argv+[''])[2])),one(seq(mdl,bd,lo,hi))

da={n:k for k,n in a}; db={n:k for k,n in b}
print(sym[:50],hex(va),len(a),len(b)); print('only original',[(k,n) for k,n in a if n not in db]); print('only ours',[(k,n) for k,n in b if n not in da])
print('number differs',[(n,da[n],db[n]) for n in da if n in db and da[n]!=db[n]][:40])
print('order differs at',[(x,y) for x,y in zip([x[1] for x in a],[x[1] for x in b]) if x!=y][:8])
