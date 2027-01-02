# differences of table_stores "all" that are not explained by base classes (type information of the original)
import re,sys,struct,os,pefile,collections
im=bytes(pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image()); B=0x400000
d=lambda a: struct.unpack_from('<I',im,a-B)[0]
def bases(v):
    try:
        col=d(v-4); ch=d(col+16); n=d(ch+8); arr=d(ch+12); return {im[d(d(arr+4*i))+8+4-B:][:300].split(b'\0')[0].decode('latin1') for i in range(n)}
    except Exception: return set()
K={}
for l in open('data/recomp/vtable_map.tsv'):
    r=l.split('\t')
    if r[1][:2]=='0x': K[r[0]]=int(r[1],16)
def cls(s): return re.sub(r'@@6B.*$','@@',s[4:])
n=collections.Counter()
for l in open(sys.argv[1]):
    if ' differs' not in l and ' only ' not in l: continue
    a,b,s=[x.strip() for x in l.rstrip('\n').split(' | ')]; f=a.split(); k=f[1]
    if k=='differs':
        x,y=f[3],b; X,Y=cls(x),cls(y); bx,by=bases(K[x]) if x in K else set(),bases(K[y]) if y in K else set()
        if X in by or Y in bx: n['base']+=1; continue
    elif 'only' in k or k in('ours','original'):
        n[k]+=1
        if len(sys.argv)<3: continue
    print(l.rstrip()[:260]); n['left']+=1
print(n)
