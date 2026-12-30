#!/usr/bin/env python3
"""List the rebuilt functions in the hook DLL that have a known original (reverse detours).

usage: hook_rev_list.py <swgrecomp.map> <out> [all]   (run from the repository root)
  <out>     lines "dll-rva original-va symbol"
  <out>.rt  lines "dll-rva original-va": the file to name in SWGRECOMP_REV
Needs build/hooks/pairs.txt (gen_hooks.py --pairs-only). Without `all`, pairs listed in
data/recomp/pair_bad.txt are left out. See docs/findings/2026-12-26-reverse-detours.md.
"""
import sys,re,os
mp,out=sys.argv[1],sys.argv[2]
P={l.split()[1]:l.split()[0] for l in open('build/hooks/pairs.txt')}
bad=set(open('data/recomp/pair_bad.txt').read().split()) if os.path.exists('data/recomp/pair_bad.txt') and 'all' not in sys.argv else set()
A={}; base=None
for l in open(mp,errors='replace'):
    m=re.match(r' Preferred load address is ([0-9a-f]+)',l)
    if m: base=int(m[1],16)
    m=re.match(r' (\d{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8}) ',l)
    if m and m[1]=='0001': A.setdefault(int(m[3],16),[]).append(m[2])
n=0; shared=0; small=0
L=sorted(A); NEXT=dict(zip(L,L[1:]))
with open(out,'w') as f, open(out+'.rt','w') as g:
    for a,ss in sorted(A.items()):
        vs={P[s] for s in ss if s in P}
        if not vs: continue
        # `??_E` (vector deleting destructor) is the linker's alias of the `??_G` one at the same address
        if len(vs)>1 or any(s not in P for s in ss if not s.startswith(('_swg','??_E'))) and len(ss)>1: shared+=1; continue
        s=[s for s in ss if s in P][0]
        if s in bad: continue
        v=vs.pop()[2:]; f.write('%x %s %s\n'%(a-base,v,s)); n+=1
        # the jump takes five bytes; in a shorter function it would overwrite the next one, so that one stays rebuilt
        if NEXT.get(a,a+16)-a<5: small+=1; continue
        g.write('%x %s\n'%(a-base,v))
    # C runtime functions that must run in the original's runtime (data/recomp/crt_bind.tsv)
    crt=0
    if os.path.exists('data/recomp/crt_bind.tsv'):
        import csv
        R={}
        for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8')):
            if r['area']=='crt' or r['name']=='snprintf' or re.match(r'lib-signature:(libxml2|zlib)',r['evidence']): R.setdefault(r['name'],[]).append(r['va'])
        S={s:a for a,ss in A.items() for s in ss}
        for l in open('data/recomp/crt_bind.tsv'):
            c=l.split()
            if len(c)!=2 or l.startswith('#') or c[0]=='symbol' or c[0] not in S: continue
            if c[1].startswith('0x'): R[c[1]]=[c[1]]
            if len(R.get(c[1],[]))!=1: sys.exit('crt_bind.tsv: %s is not one registry row in area crt'%c[1])
            v=R[c[1]][0][2:]; f.write('%x %s %s\n'%(S[c[0]]-base,v,c[0])); g.write('%x %s\n'%(S[c[0]]-base,v)); crt+=1
print('reverse pairs',n,'shared address skipped',shared,'runtime functions',crt,'too short to jump',small)
