# unwind_owner.py EXE VA...
# for a clean-up piece: the state it belongs to and the calls made right before and after that state is entered
import csv,re,capstone,pefile,bisect,struct,sys
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
O=pefile.PE(sys.argv[1],fast_load=True); m=bytes(O.get_memory_mapped_image())
R=[r for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')) if r[0].startswith('0x')]
nm={int(r[0],16):r[1] for r in R}; st=sorted(nm); text=m[0x1000:0x11DC000]
u=lambda a:struct.unpack_from('<I',m,a-0x400000)[0]
def users(v):
    """all calls and jumps to v"""
    out=[]
    for k in re.finditer(b'[\xe8\xe9]',text):
        p=k.start()
        if p+5<=len(text) and (p+0x401005+struct.unpack_from('<i',text,p+1)[0])&0xFFFFFFFF==v: out.append(p+0x401000)
    return out
def owner(piece):
    """function whose unwind table names this piece, and the state"""
    b=struct.pack('<I',piece); hit=[]
    for k in re.finditer(re.escape(b),m[0x11DC000:0x144D000]):
        a=0x400000+0x11DC000+k.start(); e=a-4                     # {toState, action}
        for i in range(200):                                     # FuncInfo: magic, maxState, map
            q=struct.pack('<I',e-8*i); z=m.find(q,0x11DC000,0x144D000)
            while z>0:
                if u(z+0x400000-8)==0x19930520 and u(z+0x400000-4)>i:
                    fi=z+0x400000-8; h=text.find(b'\xb8'+struct.pack('<I',fi))+0x401000
                    f=text.find(b'\x68'+struct.pack('<I',h)); return f+0x401000,i
                z=m.find(q,z+4,0x144D000)
    return None,None
for x in sys.argv[2:]:
    v=int(x,16); print('#',x,nm[v][:80])
    for c in users(v)[:6]:
        i=bisect.bisect_right(st,c)-1
        piece=None
        for off in (3,6): 
            t=list(md.disasm_lite(m[c-off-0x400000:c-0x400000],c-off))
            if len(t)==1 and t[0][2]=='lea': piece=c-off
        f,s=owner(piece) if piece and m[c-0x400000]==0xE9 else (None,None)
        if not f: print('   direct %X in %s'%(c,nm[st[i]][:100])); continue
        i=bisect.bisect_right(st,f)-1; a=st[i]; print('   piece %X state %d of %X %s'%(piece,s,a,nm[a][:110]))
        L=list(md.disasm_lite(m[a-0x400000:st[i+1]-0x400000],a)); n=0
        for j,y in enumerate(L):
            if y[2]=='mov' and '[ebp - 4]' in y[3].split(',')[0] and re.search(r', (0x[0-9a-f]+|\d+)$',y[3]) and int(y[3].split(', ')[1],0)==s:
                for z in L[max(0,j-6):j+7]:
                    if z[2]=='call': 
                        q=z[3]; print('       %s %X call %s'%('before' if z[0]<y[0] else 'after ',z[0],nm.get(int(q,16),q)[:170] if q.startswith('0x') else q))
