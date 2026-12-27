#!/usr/bin/env python3
"""Place variables by the joint evidence of all functions that use them. A stage of hook_global_map.py.

Votes compare one function at a time. This stage looks at one variable at a time: an address fits when
the originals of (nearly) all its paired users refer to it at the same member offsets, with the same
kind of access, and no placed variable lies there.

  1. one address fits best and no other unplaced variable wants it: placed.
  2. several variables fit the same few addresses (three lists cleared by the same two functions):
     the assignment in which every user function meets the variables in our order is taken, if there
     is exactly one.

Self-test (known variables hidden, 25 percent, 2026-12-27): stage 1 placed 520, all right; stage 2
placed 301, 300 right. The wrong one had another initial value; `badvalue` now rules that out.
"""
import collections,re

def run(PAIRS,LSIG,OSIG,known,badvalue,skip=(),data0=0x184D000,rounds=6):
    """known: symbol -> address. Returns symbol -> (address, reason)."""
    K=dict(known); use=collections.defaultdict(dict); ext=collections.defaultdict(int); pos={}
    for va,name,O,U in PAIRS:
        pos[va]=({v:i for i,v in enumerate(O)},{x:i for i,x in enumerate(U)})
        d=collections.defaultdict(list)
        for n,a in U: d[n].append(a)
        for n,a in d.items(): use[n][va]=(name,a,O); ext[n]=max(ext[n],max(a))
    def span(n):
        m=ext[n]+4
        if re.search(r'@@[0-3]V\?\$(vector|basic_string|map|set|multimap|multiset)@',n): m=max(m,12)
        if re.search(r'@@[0-3]VStringId@@',n): m=max(m,28)
        if re.search(r'@@[0-3]V\?\$Transceiver@',n): m=max(m,0x38)
        return min(m,0x4000)
    occ=set()
    def mark(n,v): occ.update(range(v,v+span(n)))
    for n,v in K.items(): mark(n,v)
    def cand(n):
        us=use[n]; c=collections.Counter(); sg=collections.Counter(); tot=sum(len(a) for _,a,_ in us.values())
        for va,(nm,adds,O) in us.items():
            po=pos[va][0]; l=LSIG.get(nm,{}); seen=set()
            for x in O:
                for k in adds:
                    b=x-k
                    if b in seen or b<data0 or b in occ: continue
                    seen.add(b)
                    for k2 in adds:
                        if b+k2 in po:
                            c[b]+=1; p=l.get((n,k2))
                            if p is not None and p==OSIG.get((va,b+k2)): sg[b]+=1
        sp=span(n)
        r=[(k,sg[b],b) for b,k in c.items() if k>=tot*.8 and sg[b]>=k*.6 and not any(b+z in occ for z in range(0,sp,4))
           and not badvalue(n,b,len(us)>1)]
        r.sort(reverse=True); return r,tot,len(us)
    res={}
    def put(n,b,why): res[n]=(b,why); K[n]=b; mark(n,b)
    un=[n for n in use if n not in K and n not in skip and not n.startswith('?$S')]
    def alone():
        got=0
        for _ in range(rounds):
            C={n:cand(n) for n in un if n not in res}; claim=collections.defaultdict(list); new=0
            for n,(r,t,u) in C.items():
                for k,s,b in r:
                    if k>=r[0][0]*.95: claim[b].append((t,n))
            for n,(r,t,u) in sorted(C.items(),key=lambda x:-x[1][1]):
                if not r or t<2 or r[0][2] in occ: continue
                k,s,b=r[0]
                if len(r)>1 and r[1][0]>=k and r[1][1]>=s*.9: continue
                if any(z!=n and tz>=t*.5 for tz,z in claim[b]): continue
                put(n,b,'joint: %d of %d references of %d users fit, no rival'%(k,t,u)); new+=1
            got+=new
            if not new: break
        return got
    def inorder(asg):
        for va in {v for m in asg for v in use[m]}:
            po,pu=pos[va]; q=[]
            for (nn,k),j in pu.items():
                w=asg.get(nn,K.get(nn))
                if w is not None and w+k in po: q.append((j,po[w+k],nn in asg))
            q.sort()
            if any((x[2] or y[2]) and x[1]>y[1] for x,y in zip(q,q[1:])): return False
        return True
    def order():
        C={}; by=collections.defaultdict(set); new=0; seen=set()
        for n in un:
            if n in res: continue
            r,t,u=cand(n); r=[x for x in r if x[0]>=t*.95]
            if r:
                C[n]=r
                for x in r: by[x[2]].add(n)
        for n in C:
            if n in seen: continue
            g={n}; st=[n]; B=set()
            while st:
                for x in C[st.pop()]:
                    B.add(x[2])
                    for z in by[x[2]]:
                        if z not in g: g.add(z); st.append(z)
            seen|=g
            if len(g)>12 or len(B)>60: continue
            L=sorted(g); sols=[]; cnt=[0]
            def rec(i,asg):
                cnt[0]+=1
                if cnt[0]>4000 or len(sols)>1: return
                if i==len(L): sols.append(dict(asg)); return
                m=L[i]
                for x in C[m]:
                    b=x[2]; sp=span(m)
                    if any(not(b+sp<=y or y+span(z)<=b) for z,y in asg.items()): continue
                    asg[m]=b
                    if inorder(asg): rec(i+1,asg)
                    del asg[m]
            rec(0,{})
            if len(sols)==1 and cnt[0]<=4000:
                for m,b in sols[0].items(): put(m,b,'joint: the only order of use that fits, %d variables, %d users'%(len(g),len(use[m]))); new+=1
        return new
    for _ in range(rounds):
        a=alone(); b=order(); print('joint stage new',a,'by order',b)
        if not b: break
    return res
