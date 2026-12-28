#!/usr/bin/env python3
"""List code references that name an address outside the symbol they belong to.

usage: hook_edge_list.py <library.lib> <swgrecomp.dll> <swgrecomp.map> <bind.txt> <out>
  <out>      lines "site-dll-rva original-value": the file to name in SWGRECOMP_EDGE
  <out>.tsv  the same with function, symbol, addend and what the loader would have used

A loop over an array often ends with a compare against the address one past the array (`cmp esi,
array+0x20`), and may start before it (`array-4`). In the linked DLL that address lies in the next
variable, so the loader, which binds by address, leaves it alone or binds it to the wrong variable,
and the loop does not end. The object files still hold symbol and addend, so the right value is
original(symbol) + addend. Found through UIPopupMenu::RecreateButtons (2026-12-27).
"""
import sys,re,struct,bisect,os
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
import hook_safety as H
lib,dll,mp,bind,out=sys.argv[1:6]
B=[tuple(int(x,16) for x in l.split()) for l in open(bind) if l.strip()]
B.sort(); K=[b[0] for b in B]
def loader(rva):
    i=bisect.bisect_right(K,rva)-1
    return B[i][2]+rva-B[i][0] if i>=0 and rva-B[i][0]<B[i][1] else None
start={b[0]:b[2] for b in B}
base=None; sym={}
for l in open(mp,errors='replace'):
    m=re.match(r' Preferred load address is ([0-9a-f]+)',l)
    if m: base=int(m[1],16)
    m=re.match(r' (\d{4}):[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8}) ',l)
    if m and m[1]!='0000': sym.setdefault(m[2],int(m[3],16)-base)
d=open(dll,'rb').read()
pe=struct.unpack_from('<I',d,0x3C)[0]; ns=struct.unpack_from('<H',d,pe+6)[0]; op=struct.unpack_from('<H',d,pe+20)[0]
S=[struct.unpack_from('<IIII',d,pe+24+op+40*i+8) for i in range(ns)]   # vsize rva rawsize rawptr
imgbase=struct.unpack_from('<I',d,pe+24+28)[0]
def at(rva):
    for vs,va,rs,rp in S:
        if va<=rva and rva+4<=va+rs: return struct.unpack_from('<I',d,rp+rva-va)[0]
R={}; tested=0
for n,b in H.members(lib):
    if len(b)<20 or struct.unpack_from('<HH',b,0)[0]!=0x14C: continue
    p=H.parse_obj(b)
    if not p: continue
    sy=p[1]; nsec=struct.unpack_from('<H',b,2)[0]; o=struct.unpack_from('<H',b,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',b,20+o+i*40) for i in range(nsec)]
    fn={}
    for s in sy:
        if s and s[2]>0 and raw[s[2]-1][9]&0x20 and s[0] in sym: fn.setdefault(s[2],(s[0],s[1]))
    for k,(name,val) in fn.items():
        r=raw[k-1]
        for i in range(r[7]):
            off,sx,ty=struct.unpack_from('<IIH',b,r[5]+i*10)
            if ty!=6 or not sy[sx]: continue
            t=sy[sx][0]
            if t not in sym or sym[t] not in start: continue
            add=struct.unpack_from('<i',b,r[4]+off)[0]
            site=sym[name]+off-val; want=start[sym[t]]+add; have=loader(sym[t]+add); tested+=1
            if want==have: continue
            if at(site)!=(imgbase+sym[t]+add)&0xFFFFFFFF: continue   # another object's copy was linked
            R[site]=(want,name,t,add,have)
with open(out,'w',newline='\n') as f:
    for s in sorted(R): f.write('%x %x\n'%(s,R[s][0]&0xFFFFFFFF))
with open(out+'.tsv','w',newline='\n') as f:
    for s in sorted(R): w=R[s]; f.write('%x %x %s %s %d %s\n'%(s,w[0]&0xFFFFFFFF,w[1],w[2],w[3],'unbound' if w[4] is None else '%x'%w[4]))
print('references',tested,'outside their symbol',len(R),'functions',len({r[1] for r in R.values()}),'bound to the wrong place',sum(r[4] is not None for r in R.values()))
