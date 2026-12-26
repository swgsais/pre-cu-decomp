# Move hooks between data/recomp/hook_allow.txt and hook_parked.tsv from the three check results.
import collections
A='data/recomp/hook_allow.txt'; P='data/recomp/hook_parked.tsv'
bad=collections.defaultdict(list); seen=set()
for f,n in (('field','field'),('vslot','slot'),('ret','arguments')):
    for l in open('build/hooks/%s_stl.tsv'%f,encoding='latin1'):
        c=l.rstrip('\n').split('\t')
        if len(c)<2 or c[0]=='verdict': continue
        va=c[1].upper().replace('0X',''); seen.add(va)
        if c[0]=='shifted': bad[va].append(n)
raw=open(A,newline='').read(); nl='\r\n' if '\r\n' in raw else '\n'
al=raw.split(nl); cur=[x.strip().upper() for x in al if x.strip() and not x.startswith('#')]
praw=open(P,newline='').read(); pnl='\r\n' if '\r\n' in praw else '\n'
pl=praw.rstrip().split(pnl); head,rows=pl[0],[r.split('\t') for r in pl[1:]]
key=lambda v:v.upper().replace('0X','')
back=[r for r in rows if key(r[0]) in seen and not bad.get(key(r[0]))]
keep=[r for r in rows if r not in back]
new=[v for v in cur if bad.get(v)]
print('allow',len(cur),'parked',len(rows),'unpark',len(back),'newly failing',len(new),new[:20],'parked but unchecked',len([r for r in rows if key(r[0]) not in seen]))
import sys
if 'write' in sys.argv:
    for r in keep:
        if bad.get(key(r[0])): r[2]='+'.join(bad[key(r[0])])
    comm=[x for x in al if x.startswith('#')]
    have=[v for v in cur if v not in new]+[key(r[0]) for r in back if key(r[0]) not in set(cur)]
    open(A,'w',newline='').write(nl.join(comm+have)+nl)
    open(P,'w',newline='').write(pnl.join([head]+['\t'.join(r) for r in keep])+pnl)
    open('build/unparked.txt','w').write('\n'.join(key(r[0]) for r in back))
