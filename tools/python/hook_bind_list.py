#!/usr/bin/env python3
"""List the data symbols in the hook DLL that have a known address in the original (data binding).

usage: hook_bind_list.py <swgrecomp.map> <out> [bound-symbols-out]   (run from the repository root)
  <out>  lines "dll-rva size original-va": the file to name in SWGRECOMP_BIND
  [bound-symbols-out]  symbol names, for the fifth argument of hook_safety.py
Reads data/recomp/global_map.tsv (hook_global_map.py), data/recomp/global_manual.tsv,
data/recomp/init_map.tsv (hook_init_map.py), data/recomp/text_map.tsv (hook_text_map.py) and
data/recomp/vtable_map.tsv (hook_vtable_map.py) and
data/recomp/type_map.tsv (hook_type_map.py). A mapped
row is used only when no other row claims the same address and no strong vote disagrees. The size
of a symbol is the distance to the next symbol in the map, at most 0x4000.
"""
import sys,re,collections,os
mp,out=sys.argv[1],sys.argv[2]
G={}; MAN=set()   # MAN: placed by hand, with evidence
rows=[l.rstrip('\n').split('\t') for l in open('data/recomp/global_map.tsv')][1:]
dup=collections.Counter(r[1] for r in rows)
for r in rows:
    # a few votes from functions that differ do not outweigh a large majority
    if dup[r[1]]==1 and (int(r[3])==0 or int(r[2])>=8 and int(r[3])*5<=int(r[2])): G[r[0]]=int(r[1],16)
for l in open('data/recomp/global_manual.tsv').read().splitlines()[1:]:
    c=l.split('\t'); G[c[0]]=int(c[1],16); MAN.add(c[0])
if os.path.exists('data/recomp/init_map.tsv'):   # hook_init_map.py: constants placed by the text they hash
    for l in open('data/recomp/init_map.tsv').read().splitlines()[1:]:
        c=l.split('\t'); G.setdefault(c[0],int(c[1],16)); MAN.add(c[0])
TXT=set()
if os.path.exists('data/recomp/text_map.tsv'):   # hook_text_map.py: strings and StringIds placed by their text
    for l in open('data/recomp/text_map.tsv',encoding='utf-8').read().splitlines()[1:]:
        c=l.split('\t')
        if c[0] not in MAN: G[c[0]]=int(c[1],16); MAN.add(c[0]); TXT.add(c[0])
VT=set()
if os.path.exists('data/recomp/vtable_map.tsv'):
    for l in open('data/recomp/vtable_map.tsv').read().splitlines()[1:]:
        c=l.split('\t'); G[c[0]]=int(c[1],16); VT.add(c[0])   # a vtable is bound at its first slot only
TD=set()
if os.path.exists('data/recomp/type_map.tsv'):
    for l in open('data/recomp/type_map.tsv').read().splitlines()[1:]:
        c=l.split('\t'); G[c[0]]=int(c[1],16); TD.add(c[0])   # a type descriptor: vtable pointer and cached name
A=[]; base=None
for l in open(mp,errors='replace'):
    m=re.match(r' Preferred load address is ([0-9a-f]+)',l)
    if m: base=int(m[1],16)
    m=re.match(r' (\d{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8}) ',l)
    if m and m[1]!='0000': A.append((int(m[3],16),m[2]))
A.sort(); addrs=sorted({a for a,_ in A}); nxt={a:(addrs[i+1] if i+1<len(addrs) else a+4) for i,a in enumerate(addrs)}
TSIZE={'_N':1,'D':1,'E':1,'C':1,'F':2,'G':2,'H':4,'I':4,'J':4,'K':4,'M':4,'N':8,'_J':8,'_K':8,'W4':4}
# an array has the decorated name of a pointer (`T x[7]` is `x@@3PAUT@@A`), so the name does not give its size
PTR=re.compile(r'@@[0-3][PQ]')
# a vector is three floats, a colour four, a string three pointers: these names give the whole size, so
# nothing else lies inside
EXACT=re.compile(r'@@?[0-4]VVector(Argb)?@@[AB]$|@Vector(Argb)?@@2V1@[AB]$'
    r'|@@?[0-4]V\?\$basic_string@(?:D|_S)V\?\$char_traits@(?:D|_S)@_STL@@V\?\$allocator@(?:D|_S)@2@@_STL@@[AB]$')
def tsize(name):      # size of a variable of a built-in type, from its decorated name
    if re.search(r'@@[0-3]VUILowerString@@[AB]$',name): return 4   # one 4-byte hash, see UILowerString.h
    m=EXACT.search(name)
    if m: return 16 if 'Argb' in m[0] else 12
    m=re.search(r'@@[0-3](_N|_J|_K|W4|[CDEFGHIJKMN])',name)
    m=m or re.search(r'@4(_N|_J|_K|[CDEFGHIJKMN])[AB]$',name)     # a static of a function
    return TSIZE[m.group(1)] if m else 0x4000
rows=[(G[s],4 if s in VT else 8 if s in TD else min(nxt[a]-a,tsize(s)),a,s) for a,s in A if s in G]
rows.sort(); drop=set()
# a 2, 4 or 8 byte number is never at an address its size (at most 4) does not divide: a wrong vote
for v,z,_,s in rows:
    m=re.search(r'@@?[0-4]([FGHIJKMN])[AB]$',s)
    if m and not re.match(r'\?\$S\d+@',s) and v%min(4,TSIZE[m[1]]): drop.add(s)     # the original's guard flags are bytes
if drop: print('misaligned symbols dropped',len(drop),sorted(drop)[:6])
rows=[r for r in rows if r[3] not in drop]
# The flag word of a function's local statics is four bytes in our build and one byte in the
# original (ClientObject::getDescriptionStringId: flag byte 0x0191346C, the bool ms_viewer at
# 0x0191346D). Our code reads and writes four bytes there and changes bit 0 to 7 only, so for the
# overlap test the word counts as one byte.
GUARD=re.compile(r'^\?\$S\d+@')
# The distance to the next symbol includes padding: our compiler starts large objects at multiples
# of 8 or 16, the original at multiples of 4 (a 12-byte vector takes 16 bytes here). So a symbol
# that runs at most 12 bytes into the next one is cut to the room it has.
for i in range(len(rows)-1):
    v0,z0,a,s0=rows[i]; v1=rows[i+1][0]
    if v0<v1<v0+z0 and (v0+z0<=v1+12 or PTR.search(s0)) and s0 not in VT and not EXACT.search(s0): rows[i]=(v0,v1-v0,a,s0)
for (v0,z0,_,s0),(v1,_,_,s1) in zip(rows,rows[1:]):
    if GUARD.match(s0): z0=1
    if v0==v1 and (s0==s1 or s0 in TXT and s1 in TXT): continue   # copies of a header constant, or equal texts
    if v1<v0+z0 and s0 not in VT and s1 not in VT:
        # two symbols on overlapping original bytes: a symbol placed by hand wins, else trust neither
        if EXACT.search(s0): print('inside a variable of known size: %s 0x%08X, after %s'%(s1[:60],v1,s0[:60]))
        if (s0 in MAN)!=(s1 in MAN): drop.add(s1 if s0 in MAN else s0)
        else: drop|={s0,s1}
if drop: print('overlapping symbols dropped',len(drop),sorted(drop)[:6])
G={s:v for s,v in G.items() if s not in drop}
n=0
with open(out,'w') as f:
    for v,z,a,s in sorted(rows,key=lambda r:r[2]):
        if s in G:
            f.write('%x %x %x\n'%(a-base,z,v)); n+=1
if len(sys.argv)>3: open(sys.argv[3],'w').write('\n'.join(sorted(G))+'\n')
print('bound symbols in dll',n,'of',len(G))
