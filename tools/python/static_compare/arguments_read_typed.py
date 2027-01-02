# rows of arguments_read reduced to parameters with a known place (everything before the first class passed by value), with the parameter's type
import ctypes,sys,re
D=ctypes.WinDLL('dbghelp'); U=D.UnDecorateSymbolName; U.argtypes=[ctypes.c_char_p,ctypes.c_char_p,ctypes.c_ulong,ctypes.c_ulong]
def un(s,f=0):
    b=ctypes.create_string_buffer(8000); U(s.encode('latin1'),b,8000,f); return b.value.decode('latin1')
def params(s):
    t=un(s)
    d=0; e=len(t)-1
    while e>=0 and t[e]!=')': e-=1
    i=e
    while i>=0:
        if t[i]==')': d+=1
        elif t[i]=='(':
            d-=1
            if d==0: break
        i-=1
    p=t[i+1:e]; L=[]; d=0; c=''
    for ch in p:
        if ch in '<(': d+=1
        if ch in '>)': d-=1
        if ch==',' and d==0: L.append(c.strip()); c=''
        else: c+=ch
    if c.strip() and c.strip()!='void': L.append(c.strip())
    head=t[:i]; return L,head
def size(p):
    if p.endswith(('*','&','*const','* const','& const')) or '(__' in p or p.startswith('enum '): return 4
    q=p.replace('const','').strip()
    if q in('double','__int64','unsigned __int64'): return 8
    if q in('bool','char','signed char','unsigned char','short','unsigned short','int','unsigned int','long','unsigned long','float','char16_t','wchar_t'): return 4
    return 0
kind=sys.argv[1]
for l in open('build/f525c_%s.txt'%kind,encoding='latin1'):
    f=l.split(); va=f[0]; sy=[x for x in f if x.startswith('?')]
    if not sy: continue
    part='partly' in l; P,head=params(sy[0])
    o={} ; off=4
    ret=head.split('__cdecl')[0].split('__thiscall')[0].split('__stdcall')[0]
    if re.search(r'(class|struct|union) [^*&]*$',ret.strip()): off=8; o[4]='(result)'
    for p in P:
        z=size(p)
        if not z: break
        for k in range(0,z,4): o[off+k]=p
        off+=z
    A=[int(x,16) for x in f[1].split(',') if x!='-']; B=[int(x,16) for x in f[2].split(',') if x!='-'] if len(f)>2 else []
    a=['%X:%s'%(x,o[x]) for x in A if x in o]; b=['%X:%s'%(x,o[x]) for x in B if x in o]
    if a or b: print(va,'partly' if part else '','| orig',' ; '.join(a)[:150],'| ours',' ; '.join(b)[:150],'|',un(sy[0],0x1000)[:90])
