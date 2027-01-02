# rows of a new static check result whose function was not in the old one: NEW OLD [N] [W]
import sys,re
N=int(sys.argv[3]) if len(sys.argv)>3 else 40; W=int(sys.argv[4]) if len(sys.argv)>4 else 150
def key(l):
    m=re.search(r'\b(?:0x)?([0-9A-Fa-f]{6,8})\b',l); return m[1].upper().zfill(8) if m else None
A=[l.rstrip('\n') for l in open(sys.argv[1],encoding='utf-8',errors='replace')]; B={key(l) for l in open(sys.argv[2],encoding='utf-8',errors='replace')}
R=[l for l in A if key(l) and key(l) not in B]; K={key(l) for l in A}
print('==',sys.argv[1],len(A),'rows; new functions',len({key(l) for l in R}),'gone',len(B-K))
for l in R[:N]: print(l[:W])
