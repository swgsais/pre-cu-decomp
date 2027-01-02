# texts the variables hold after the start-up routines, original against copy (glob.org, glob.cpy, glob.mem): python tools/python/static_compare/start_texts.py
import struct,bisect,re,sys,collections
o=open('build/glob.org','rb').read(); c=open('build/glob.cpy','rb').read(); M=[]
d=open('build/glob.mem','rb').read(); i=0
while i<len(d):
    a,s=struct.unpack_from('<II',d,i); M.append((a,s,i+8)); i+=8+s
M.sort(); MA=[m[0] for m in M]
exe=open('build/glob.org','rb').read()
# base of the loaded DLL: a pointer to the class table of a known variable would do; taken from the log of the tester through the relocated words
def find_base():
    C=collections.Counter()
    for l in open('build/hooks/bind.txt'):
        a,s,v=(int(x,16) for x in l.split()); 
        if s==8 and a+4<=len(c)+0x1000:
            w=struct.unpack_from('<I',c,a-0x1000)[0]
            if 0x50000000<=w<0x60000000: C[w&0xFFF00000]+=1
    lo=min(C); return lo
import pefile
pe=pefile.PE('build/recomp_stl/Release/swgrecomp.dll',fast_load=True); hi=pe.OPTIONAL_HEADER.SizeOfImage
BASE=int(sys.argv[1],16) if len(sys.argv)>1 else None
def rd(a,n):
    if 0x15DC000<=a<0x19BD000-n: return o[a-0x15DC000:a-0x15DC000+n]
    if BASE and BASE+0x1000<=a<BASE+hi-n: return c[a-BASE-0x1000:a-BASE-0x1000+n]
    k=bisect.bisect_right(MA,a)-1
    if k>=0 and a+n<=M[k][0]+M[k][1]: return d[M[k][2]+a-M[k][0]:M[k][2]+a-M[k][0]+n]
    return None
if BASE is None:
    # the relocation table gives words that hold BASE+x; compare with the file
    im=pe.get_memory_mapped_image(); pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_BASERELOC']]); C=collections.Counter()
    for b in pe.DIRECTORY_ENTRY_BASERELOC[-40:]:
        for e in b.entries[:50]:
            if e.type==3 and e.rva-0x1000<len(c)-4: C[(struct.unpack_from('<I',c,e.rva-0x1000)[0]-struct.unpack_from('<I',im,e.rva)[0]+0x10000000)&0xffffffff]+=1
    BASE=C.most_common(1)[0][0]; print('base %X'%BASE,file=sys.stderr)
def cstr(a):
    b=rd(a,64) or rd(a,16) or b''
    m=re.match(rb'[\x09\x0a\x20-\x7e]{2,}\0',b+b'' ); return m[0] if m else None
def kind(p,q):
    """pair of dwords: a text range (string), a pointer to a text, or None"""
    return None
N={}
for p in ('data/recomp/global_map.tsv','data/recomp/global_manual.tsv'):
    for l in open(p):
        r=l.rstrip('\n').split('\t')
        if len(r)>2 and r[1].startswith('0x'): N[int(r[1],16)]=(r[0],r[-1])
n=0; bad=0; st=collections.Counter()
for l in open('build/hooks/bind.txt'):
    a,s,v=(int(x,16) for x in l.split())
    if not 0x15DC000<=v<0x19BD000-s: continue
    x=o[v-0x15DC000:v-0x15DC000+s]; y=c[a-0x1000:a-0x1000+s]; out=[]
    for i in range(0,min(len(x),4096)-3,4):
        p,q=struct.unpack_from('<I',x,i)[0],struct.unpack_from('<I',y,i)[0]
        if p==q: continue
        if i+8<=len(x):
            p2,q2=struct.unpack_from('<I',x,i+4)[0],struct.unpack_from('<I',y,i+4)[0]
            lp,lq=p2-p,q2-q
            if p>0x400000 and q>0x400000 and 0<=lp<8192 and 0<=lq<8192:
                t,u=rd(p,lp) if lp else b'',rd(q,lq) if lq else b''
                if t is not None and u is not None and all(w in b'\t\n\r\0' or 32<=w<127 for w in t[:400]+u[:400]):
                    st['text']+=1
                    if t!=u: out.append('+%X "%s" / "%s"'%(i,t.replace(b'\0',b'')[:60].decode('latin1'),u.replace(b'\0',b'')[:60].decode('latin1')))
                    continue
        t,u=cstr(p),cstr(q)
        if t or u:
            st['ptr']+=1
            if t!=u: out.append('+%X *%s / *%s'%(i,t,u))
        else: st['other']+=1
    if out:
        bad+=1; print('%08X %X %s %s [%s]'%(v,s,' ; '.join(out[:3]),re.sub(r'@\?A0x\w+','@?A',N.get(v,('?',''))[0])[:70],N.get(v,('',''))[1][:50]))
print(st,bad,file=sys.stderr)
