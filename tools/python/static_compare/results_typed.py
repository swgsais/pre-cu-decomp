# RET rows of arguments_read whose function has a result type: constructors and results other than void
import os
import re,sys
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'arguments_read_typed.py')).read().split('kind=sys.argv[1]')[0])
for k in ('reto','retc'):
    for l in open('build/f525c_%s.txt'%k,encoding='latin1'):
        f=l.split(); sy=[x for x in f if x.startswith('?')]
        if not sy: continue
        t=un(sy[0]); h=t.split('(')[0]
        r=re.sub(r'^(public|private|protected): ','',t); r=re.sub(r'^(virtual|static) ','',r)
        if r.startswith('void '): continue
        c=sy[0].startswith('??0') or sy[0].startswith('??1')
        if sy[0].startswith('??1'): continue
        print(k,'ctor' if c else 'res ',f[0],' '.join(f[1:-1])[:50],'|',t[:130])
