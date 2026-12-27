#!/usr/bin/env python3
"""Compare which global variables a rebuilt function touches with the original.

usage: hook_global_check.py <SwgClient_r.exe> <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

Needs build/hooks/pairs.txt, build/hooks/hooks_symbols.txt, data/recomp/global_map.tsv,
data/recomp/global_manual.tsv and data/target/functions.csv.

Only mapped globals count. The original may touch only a field inside a global (the size of a map is at
its address + 4), so for `extra` an address up to 64 bytes past a mapped global counts as that global. A reference that moved into or out of a direct callee is inlining, not
a difference, so both sides are compared with the other side's direct callees included.

verdict `extra`: ours reads or writes a mapped global the original does not touch (a later-era
guard, for example). `missing`: the original touches one ours does not. `both`: both. This is a
work list, not a pass or fail check: a wrong map entry shows up here too.
"""
import sys,struct,collections,csv,bisect,os
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
exe,lib,OUT=sys.argv[1:4]
G={}
for f in ('data/recomp/global_map.tsv','data/recomp/global_manual.tsv','data/recomp/text_map.tsv'):
    for l in open(f,encoding='utf-8'):
        c=l.rstrip('\n').split('\t')
        if len(c)>1 and c[1].startswith('0x'): G[c[0]]=int(c[1],16)
name={}
for n,a in G.items(): name.setdefault(a,n)
known=sorted(name)
d=open(exe,'rb').read(); pe=struct.unpack_from('<I',d,0x3c)[0]; ns=struct.unpack_from('<H',d,pe+6)[0]; so=pe+24+struct.unpack_from('<H',d,pe+20)[0]
S=[struct.unpack_from('<IIII',d,so+40*i+8) for i in range(ns)]
def rd(va,n):
    for vs,rva,rs,ro in S:
        if rva<=va-0x400000<rva+rs: return d[ro+va-0x400000-rva:ro+va-0x400000-rva+n]
    return b''
F=[(int(r['va'],16),int(r['size'])) for r in csv.DictReader(open('data/target/functions.csv')) if r['va'].startswith('0x')]
F.sort(); size=dict(F); starts=[a for a,_ in F]; memo={}
def orig(va):
    if va in memo: return memo[va]
    n=size.get(va,0); b=rd(va,n); g=set(); c=set(); w=set()
    for i in range(len(b)-3):
        v=struct.unpack_from('<I',b,i)[0]
        if v in name: g.add(v)
        elif 0x15DC000<=v<0x19BD000:
            j=bisect.bisect_right(known,v)-1
            if j>=0 and v-known[j]<64: w.add(known[j])
        if b[i] in (0xE8,0xE9) and i+5<=len(b):
            t=(va+i+5+struct.unpack_from('<i',b,i+1)[0])&0xffffffff
            if t in size: c.add(t)
    memo[va]=(g,c,g|w); return memo[va]
defsec={}; rel={}; code={}; oid=0
for mname,body in H.members(lib):
    p=H.parse_obj(body)
    if not p: continue
    secs,syms=p
    for si,(nm,ch,relptr,nrel) in enumerate(secs):
        code[(oid,si+1)]=bool(ch&H.IMAGE_SCN_CNT_CODE); res=[]
        if ch&H.IMAGE_SCN_CNT_CODE:
            for r in range(nrel):
                va,sx,typ=struct.unpack_from('<IIH',body,relptr+r*10); s=syms[sx]
                if s is not None and typ in (6,0x14): res.append((typ,s[0],(oid,s[2]) if s[2]>0 else None))
        rel[(oid,si+1)]=res
    for s in syms:
        if s and s[2]>0 and s[4]==2 and code[(oid,s[2])]: defsec.setdefault(s[0],(oid,s[2]))
    oid+=1
def ours(k):
    g=set(); c=set()
    for typ,n,loc in rel.get(k,()):
        if typ==6 and n in G: g.add(G[n])
        elif typ==0x14:
            t=loc if loc and code.get(loc) else defsec.get(n)
            if t: c.add(t)
    return g,c
P={}
for l in open('build/hooks/pairs.txt'):
    a,n=l.split()[:2]; P.setdefault(int(a,16),[]).append(n)
rows=[]; cnt=collections.Counter()
for l in open('build/hooks/hooks_symbols.txt'):
    va=int(l.split()[0],16); q=[n for n in P.get(va,[]) if n in defsec]
    if not q or va not in size: cnt['none']+=1; continue
    og,oc,ow=orig(va); mg,mc=ours(defsec[q[0]])
    extra=mg-ow; missing=og-mg
    if extra:
        for c in oc: extra-=orig(c)[2]
    if missing:
        for c in mc: missing-=ours(c)[0]
    k='both' if extra and missing else 'extra' if extra else 'missing' if missing else 'same'; cnt[k]+=1
    f=lambda s:' '.join('%08X:%s'%(a,name[a].split('@')[0].lstrip('?')+'@'+name[a].split('@')[1] if '@' in name[a] else name[a]) for a in sorted(s))
    rows.append((k,'0x%08X'%va,q[0],f(extra),f(missing)))
with open(OUT,'w',newline='\n',encoding='utf-8') as o:
    o.write('verdict\tva\tsymbol\textra\tmissing\n')
    for r in rows: o.write('\t'.join(r)+'\n')
print('globals checked',len(rows),dict(cnt))
