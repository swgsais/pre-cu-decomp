# self_loading.py EXE
# paired functions that load their own ecx (static clean-ups and forwarders) but are named as members, or the reverse
import re,csv,pefile,struct,sys
A=pefile.PE(sys.argv[1],fast_load=True); m=A.get_memory_mapped_image()
R={int(r[0],16):r for r in list(csv.reader(open('symbols/functions.csv',encoding='utf-8',newline='')))[1:]}
live={int(x,16) for x in open('data/recomp/hook_allow.txt').read().split()}
c={}
for l in open('build/hooks/pairs.txt'):
    q=l.split()
    if len(q)<2: continue
    v=int(q[0],16); o=v-0x400000; b=m[o:o+12]
    k=None
    if b[0]==0xB9 and b[5]==0xE9: k='mov ecx;jmp'
    elif b[0]==0xB9 and b[5]==0xE8: k='mov ecx;call'
    if not k: continue
    s=q[1]; mem=bool(re.search(r'@@[IQAUMEB][AB]?E|@@[A-Z]AE',s)) 
    d=(v,k,s,R[v][1]); c.setdefault((k,mem,v in live),[]).append(d)
for k,h in sorted(c.items()): 
    print(k,len(h))
    if k[1]:
        for d in h[:40]:
            t=d[0]+10+struct.unpack('<i',m[d[0]-0x400000+6:d[0]-0x400000+10])[0]
            print('   %X -> %X %s | %s | %s'%(d[0],t,d[2][:70],d[3][:60],R.get(t,['','?'])[1][:50]))
