#!/usr/bin/env python3
"""List the static initialisers the hook DLL must run for its own constants.

usage: hook_init_list.py <swgrecomp.map> <const_ok.txt> <bound-only.txt> <out>   (from the repository root)
  <const_ok.txt>    constants built from literals only (hook_const_list.py)
  <bound-only.txt>  data symbols bound to the original's copy (hook_bind_list.py)
  <out>  lines "dll-rva": the file to name in SWGRECOMP_INIT

The DLL is linked with its own entry point and never runs C++ static initialisers. A constant with a
constructor is therefore all zeros in it, unless it is bound to the original's copy. The loader runs
the initialisers listed here just before the original's WinMain, when the original's heap is up.
A bound constant is left out: its initialiser would construct the original's object a second time.
"""
import sys,re
mp,okf,bdf,out=sys.argv[1:5]
ok=set(open(okf).read().split())-set(open(bdf).read().split())
key=set(ok)|{re.split(r'@@(?=[0-3])',n)[0] for n in ok}
bound={re.split(r'@@(?=[0-3])',n)[0] for n in open(bdf).read().split()}
base=None; R=set(); names=set()
for l in open(mp,errors='replace'):
    m=re.match(r' Preferred load address is ([0-9a-f]+)',l)
    if m: base=int(m[1],16)
    m=re.match(r' \d{4}:[0-9a-f]{8}\s+(\?\?__E\S+@@YAXXZ)\s+([0-9a-f]{8}) ',l)
    if not m: continue
    n=m[1][5:-7]; n=n if n.startswith('?') else '?'+n
    if n in key and not ('@@' not in n and n in bound): R.add(int(m[2],16)-base); names.add(n)
open(out,'w',newline='\n').write(''.join('%x\n'%r for r in sorted(R)))
print('constants with an initialiser to run',len(names),'initialisers',len(R))
