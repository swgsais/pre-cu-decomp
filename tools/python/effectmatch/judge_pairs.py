# Judges matched pairs from a run of ../difftest.py: return values of functions that return something, memory that only
# one side takes, memory that differs, and runs in which the original did nothing at all ("idle": such a run proves nothing).
# usage: judge_pairs.py NAME   reads build/dt/NAME.tsv, writes build/judge_NAME.txt
import re,sys,csv,collections
P={l.split()[0][2:]:l.split()[1] for l in open('build/hooks/pairs.txt')}
def kind(u):
    if u.startswith(('??1','??_D')): return 'void'
    if u.startswith('??0') : return 'ptr'
    if u.startswith(('??_G','??_E')): return 'ptr'
    m2=re.search(r'@@(?:YA|YG|YI|SA|SG|CA|KA|[QAIUEM][AB]E|[QAIUEM][AB]G)([?A-Z_]\S*)$',u)
    if not m2: return '?'
    r=m2[1]
    if r[0]=='X': return 'void'
    if r.startswith('_N') or r[0] in 'DCE': return 'byte'
    if r.startswith('?A') : return 'struct'
    if r[0] in 'MN': return 'float'
    return 'ptr'
def bad(f,u):
    d,s,ax,act,lone=int(f[1]),int(f[2]),int(f[6]),int(f[9]),int(f[10]); k=kind(u); o=[]
    if not d: return o
    if ax:
        m=re.search(r'eax (\w+) and (\w+)',f[7])
        if k=='ptr' and ax*5>d: o.append('returns')
        if k=='byte' and ax*5>d and m and (int(m[1],16)&255)!=(int(m[2],16)&255): o.append('returns')
    if lone: o.append('takes')
    if s<d: o.append('memory')
    return o
def verdict(r,u):
    '''agrees, differs or open for one row of a trial run and the symbol u that was tried'''
    if not r or int(r[1])==0: return 'open'
    if int(r[3]) or int(r[4]) or int(r[5])*5>int(r[2]) or 'takes' in r[7] or 'gives' in r[7]: return 'differs'
    b=bad(r,u)
    if 'returns' in b or 'takes' in b: return 'differs'
    if int(r[2])==0: return 'open'
    # the original did nothing and the return value does not count: that says nothing about u
    if int(r[9])==0 and kind(u) in ('void','struct','?') and int(r[6]): return 'open'
    return 'agrees'
if __name__=='__main__':
    n=sys.argv[1]; O={r['va'][2:]:r for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))}; c=collections.Counter(); L=[]
    for l in open('build/dt/%s.tsv'%n):
        f=l.rstrip('\n').split('\t')
        if f[0]=='va' or len(f)<11 or f[0] not in P: continue
        b=bad(f,P[f[0]]); c[' '.join(b) or ('undecided' if f[1]=='0' else 'idle' if f[9]=='0' and kind(P[f[0]]) in('void','struct','?') else 'fine')]+=1
        if b: L.append((f[0],' '.join(b),f[1:7]+f[9:11],P[f[0]][:90],f[7][:60]))
    print(c); open('build/judge_%s.txt'%n,'w').write('\n'.join(' '.join(map(str,x)) for x in L)+'\n')
