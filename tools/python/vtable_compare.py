# vtable_compare.py [Class...]: the target vtable (from RTTI) next to the rebuilt one.
# Reads MSVC /d1reportAllClassLayout dumps from build/lay*.txt. No arguments: list every class that differs.
import csv,re,sys,glob,collections
N={r[0]:r[1] for r in csv.reader(open('symbols/functions.csv',encoding='utf-8'))}
rows=list(csv.DictReader(open('data/rtti/vtable_slots.csv',encoding='utf-8')))
K=list(rows[0]); 
def ours():
    O={}
    for f in glob.glob('build/lay[0-9]*.txt'):
        cur=None
        for l in open(f,errors='replace'):
            m=re.match(r'(\S.*)::\$vftable@(\S*):',l)
            if m: cur=None if m[1] in O or m[2] else m[1]; 
            elif cur:
                m=re.match(r' ?(\d+)\t\| &(.*?)\s*$',l)
                if m: O.setdefault(cur,[]).append(m[2])
                elif not l.strip(): cur=None
    return O
T={}
for r in rows:
    T.setdefault((r['class'],r['vtable']),[]).append((int(r['slot']),r['target']))
V0={}
for (c,v),l in T.items():
    if c not in V0: V0[c]=[t for _,t in sorted(l)]
for r in csv.DictReader(open('data/rtti/vtables.csv',encoding='utf-8')):
    if r['subobject_offset']=='0': V0[r['class']]=[t for _,t in sorted(T[(r['class'],r['vtable'])])] if (r['class'],r['vtable']) in T else V0.get(r['class'],[])
def mem(n):
    n=re.sub(r'<.*>','',n); m=n.split('::')[-1]
    return '{dtor}' if m in('deleting_destructor','{dtor}') or m.startswith('~') else m
import difflib
def cmpv(c,full=False,O=None):
    a=V0.get(c); b=O.get(c)
    if not a or not b: return None
    A=[mem(N.get('0x'+t[2:].upper(),t)) for t in a]; B=[mem(x) for x in b]
    if full:
        for i in range(max(len(A),len(B))): print('%3X %-45s %s'%(i*4,A[i] if i<len(A) else '',B[i] if i<len(B) else ''),'' if i<len(A) and i<len(B) and A[i]==B[i] else '  <<')
    # known names in the same function bodies: a target name that exists in ours at another slot
    bad=[(i,x,B.index(x)) for i,x in enumerate(A) if x in B and x not in ('{dtor}',) and (i>=len(B) or B[i]!=x) and A.count(x)==1 and B.count(x)==1]
    return len(A),len(B),bad
if __name__=='__main__':
    O=ours()
    if sys.argv[1:]:
        for c in sys.argv[1:]: print('##',c); print(cmpv(c,True,O))
    else:
        for c in sorted(V0):
            r=cmpv(c,False,O)
            if r and (r[0]!=r[1] or r[2]): print('%-60s target %d ours %d first %s'%(c,r[0],r[1],r[2][:2]))
