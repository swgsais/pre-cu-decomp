# divisions of both bodies with their neighbours: python tools/python/static_compare/divisions_both.py VA... (through float_bodies's printer)
import os
import subprocess,sys,re
for v in sys.argv[1:]:
    t=subprocess.run([sys.executable,os.path.join(os.path.dirname(os.path.abspath(__file__)),'float_bodies.py'),'build/recomp_stl/Release/swgrecomp','build/hooks/pairs.txt',v,'-w200000'],capture_output=True,text=True).stdout
    for l in t.splitlines():
        if l.startswith('=='): print(l[:100]); continue
        P=l.strip().split('; '); k=P[0][0] if P else '?'
        for i,x in enumerate(P):
            if re.search(r'\bfi?div',x): print('  ',k,' ; '.join(P[max(0,i-5):i]),'  >>',x,'<<  ',' ; '.join(P[i+1:i+7]))
