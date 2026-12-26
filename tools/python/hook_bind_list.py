#!/usr/bin/env python3
"""List the data symbols in the hook DLL that have a known address in the original (data binding).

usage: hook_bind_list.py <swgrecomp.map> <out> [bound-symbols-out]   (run from the repository root)
  <out>  lines "dll-rva size original-va": the file to name in SWGRECOMP_BIND
  [bound-symbols-out]  symbol names, for the fifth argument of hook_safety.py
Reads data/recomp/global_map.tsv (hook_global_map.py), data/recomp/global_manual.tsv and
data/recomp/vtable_map.tsv (hook_vtable_map.py). A mapped
row is used only when no other row claims the same address and no strong vote disagrees. The size
of a symbol is the distance to the next symbol in the map, at most 0x4000.
"""
import sys,re,collections,os
mp,out=sys.argv[1],sys.argv[2]
G={}
rows=[l.rstrip('\n').split('\t') for l in open('data/recomp/global_map.tsv')][1:]
dup=collections.Counter(r[1] for r in rows)
for r in rows:
    if dup[r[1]]==1 and int(r[3])==0: G[r[0]]=int(r[1],16)
for l in open('data/recomp/global_manual.tsv').read().splitlines()[1:]:
    c=l.split('\t'); G[c[0]]=int(c[1],16)
VT=set()
if os.path.exists('data/recomp/vtable_map.tsv'):
    for l in open('data/recomp/vtable_map.tsv').read().splitlines()[1:]:
        c=l.split('\t'); G[c[0]]=int(c[1],16); VT.add(c[0])   # a vtable is bound at its first slot only
A=[]; base=None
for l in open(mp,errors='replace'):
    m=re.match(r' Preferred load address is ([0-9a-f]+)',l)
    if m: base=int(m[1],16)
    m=re.match(r' (\d{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8}) ',l)
    if m and m[1]!='0000': A.append((int(m[3],16),m[2]))
A.sort(); addrs=sorted({a for a,_ in A}); nxt={a:(addrs[i+1] if i+1<len(addrs) else a+4) for i,a in enumerate(addrs)}
rows=[(G[s],4 if s in VT else min(nxt[a]-a,0x4000),a,s) for a,s in A if s in G]
rows.sort(); drop=set()
for (v0,z0,_,s0),(v1,_,_,s1) in zip(rows,rows[1:]):
    if v1<v0+z0 and s0 not in VT and s1 not in VT: drop|={s0,s1}   # two symbols on overlapping original bytes: trust neither
if drop: print('overlapping symbols dropped',len(drop),sorted(drop)[:6])
G={s:v for s,v in G.items() if s not in drop}
n=0
with open(out,'w') as f:
    for v,z,a,s in sorted(rows,key=lambda r:r[2]):
        if s in G:
            f.write('%x %x %x\n'%(a-base,z,v)); n+=1
if len(sys.argv)>3: open(sys.argv[3],'w').write('\n'.join(sorted(G))+'\n')
print('bound symbols in dll',n,'of',len(G))
