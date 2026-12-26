#!/usr/bin/env python3
"""Compare the argument bytes of cdecl pairs: what the original's callers clean up against what
our function's signature takes.

usage: hook_cdecl_check.py <original-exe> <out.tsv>   (run from the repository root)

hook_ret_check.py compares `ret N`, which says nothing for a cdecl function: the caller cleans
the stack. An overload paired with the wrong original then passes every check, and the call
reads arguments that were never pushed. Proven on the login gate, 2026-12-26:
TextureRendererTemplate::fetchCompatibleTexture called our 6-argument TextureList::fetch, which a
single call-site vote had paired with the original's 7-argument overload at 0x007650E0.

Observed per original function: the N of every `add esp, N` that directly follows a direct call
to it. The smallest N is taken as its argument bytes: a compiler may fold the clean-up of two
calls into one add (a larger N) but never cleans less than one call pushed.
Inferred per library symbol: the argument bytes of its undecorated signature, plus 4 when it
returns a class by value. A signature with a class passed by value or `...` is not counted.

The clean-up alone proves a mismatch only one way. A larger N can be two clean-ups folded
together. A smaller N can be a partial clean-up: when the next call takes an object by value the
compiler leaves some of the old argument bytes in place and builds the object in them
(0x00A2C4F8 cleans 4 of the 16 bytes it pushed). So one site that cleans exactly what the
signature takes can be a true clean-up or a folded one (8 + 4). The original function decides:
with a standard frame, when it never touches the last argument slot of our signature and two or
more sites clean less, the pair is `shifted`; when it does touch that slot the pair is `same`.
Without a standard frame a site that cleans exactly the signature settles it as `same`, and two
or more sites that agree on less, with none exact, as `shifted`. For a larger N
the original function itself is read: with a standard frame (push ebp; mov ebp, esp) an access
to [ebp+8+signature bytes] or beyond is an argument our signature does not have.

  shifted    callers clean less than the signature takes (at MINSITES sites or more), or the
             original reads an argument beyond the signature
  different  callers clean more than the signature takes and the original does not show why
"""
import sys,os,struct,collections,csv,re,ctypes,pefile,capstone
from capstone import x86 as X
EXE,OUT=sys.argv[1:3]
MINSITES=2
dh=ctypes.WinDLL('dbghelp')
def und(s,flags=0):
    b=ctypes.create_string_buffer(8192); return b.value.decode('latin1') if dh.UnDecorateSymbolName(s.encode(),b,8192,flags) else None
def split(s):
    out=[]; d=0; cur=''
    for ch in s:
        if ch in '<(': d+=1
        elif ch in '>)': d-=1
        if ch==',' and d==0: out.append(cur.strip()); cur=''
        else: cur+=ch
    if cur.strip(): out.append(cur.strip())
    return out
SCALAR=re.compile(r'^(?:const |volatile |signed |unsigned )*(?:bool|char|wchar_t|short|int|long|float|__int8|__int16|__int32|enum [\w:<>, ]+)(?: const)?$')
def psize(t):
    t=t.strip()
    if t=='void': return 0
    if t=='...': return None
    if t.endswith(('*','&')) or '(__cdecl*)' in t or '(__stdcall*)' in t or '(__thiscall' in t or t.endswith(('* const','* volatile')): return 4
    if re.match(r'^(?:const )?(?:unsigned |signed )?(?:__int64|double)(?: const)?$',t) or t in ('long double',): return 8
    if SCALAR.match(t) or t in ('unsigned','signed'): return 4
    return None      # a class by value, or something this does not know
def argbytes(sym):
    u=und(sym)
    if not u or '__cdecl' not in u: return None
    if '*__cdecl ' in u or u.count('__cdecl ')>1 and '(__cdecl*' in u.split('__cdecl ')[0]: return None   # returns a function pointer: the last (...) is not its own list
    m=re.search(r'__cdecl [^(]*?(?:operator\(\))?\(',u)
    i=u.rfind('(') if u.endswith(')') else None
    # the parameter list is the last top-level (...) group
    d=0; j=len(u)-1
    if u[j]!=')': return None
    while j>=0:
        if u[j]==')': d+=1
        elif u[j]=='(':
            d-=1
            if d==0: break
        j-=1
    params=split(u[j+1:-1]); n=0
    for p in params:
        z=psize(p)
        if z is None: return None
        n+=z
    ret=u[:u.find('__cdecl')].strip()
    ret=re.sub(r'^(public|protected|private): ','',ret); ret=re.sub(r'^static ','',ret)
    if ret and psize(ret) is None: n+=4      # hidden pointer for a class returned by value
    return n
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
bad=set(open('data/recomp/pair_bad.txt').read().split())
P=collections.defaultdict(list)
for l in open('build/hooks/pairs.txt'):
    a,n=l.split()[:2]; P[int(a,16)].append(n)
SITES=collections.defaultdict(collections.Counter)
for s in pe.sections:
    if not s.Characteristics&0x20: continue
    d=s.get_data(); va0=base+s.VirtualAddress; i=0
    while True:
        i=d.find(b'\xE8',i)
        if i<0 or i+8>len(d): break
        t=(va0+i+5+struct.unpack_from('<i',d,i+1)[0])&0xffffffff
        if t in P:
            if d[i+5]==0x83 and d[i+6]==0xC4: SITES[t][d[i+7]]+=1
            elif d[i+5]==0x81 and d[i+6]==0xC4: SITES[t][struct.unpack_from('<I',d,i+7)[0]]+=1
            else: SITES[t][-1]+=1
        i+=1
R={int(r['va'],16):r['name'] for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8'))}
sizes={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
def reads_beyond(va,sig):
    """True when the original, with a standard frame, reads [ebp+8+sig] or beyond."""
    if va not in sizes: return False
    code=pe.get_data(va-base,sizes[va])
    if code[:3]!=b'\x55\x8b\xec': return False
    for ins in md.disasm(code,va):
        if ins.id==X.X86_INS_INT3: break
        if ins.id==X.X86_INS_AND and ins.operands[0].type==X.X86_OP_REG and ins.operands[0].reg==X.X86_REG_ESP: return False
        if ins.id==X.X86_INS_LEA: continue          # an address, perhaps of the argument block, not a read
        for op in ins.operands:
            if op.type==X.X86_OP_MEM and op.mem.base==X.X86_REG_EBP and op.mem.index==0 and 8+sig<=op.mem.disp<0x400: return True
    return False
def uses_last(va,sig):
    """True/False: the original, with a standard frame, touches the last 4-byte argument slot of
    our signature ([ebp+8+sig-4 .. +3], an address of it included). None when it cannot be told."""
    if va not in sizes or sig<4: return None
    code=pe.get_data(va-base,sizes[va])
    if code[:3]!=b'\x55\x8b\xec': return None
    for ins in md.disasm(code,va):
        if ins.id==X.X86_INS_INT3: break
        if ins.id==X.X86_INS_AND and ins.operands[0].type==X.X86_OP_REG and ins.operands[0].reg==X.X86_REG_ESP: return None
        for op in ins.operands:
            if op.type==X.X86_OP_MEM and op.mem.base==X.X86_REG_EBP and op.mem.index==0 and 8+sig-4<=op.mem.disp<8+sig: return True
    return False
rows=[]; c=collections.Counter()
for a,ns in sorted(P.items()):
    for n in ns:
        e=argbytes(n)
        if e is None: continue
        obs={k:v for k,v in SITES.get(a,{}).items() if k>=0}
        beyond=reads_beyond(a,e)
        if not obs and not beyond: c['no site']+=1; continue
        lo=min(obs) if obs else -1
        if beyond: v='shifted'
        elif e==0 and SITES[a].get(-1,0)>0: v='same'
        elif lo==e: v='same'
        elif lo<e and obs[lo]>=MINSITES and (uses_last(a,e) is False or (uses_last(a,e) is None and e not in obs)): v='shifted'
        elif e in obs: v='same'   # no arguments: no add of its own, a later add belongs to an earlier call
        elif lo<e: v='different'
        else: v='different'
        c[v]+=1
        rows.append((v,a,R.get(a,''),n,e,lo,obs.get(lo,0),sum(obs.values()),'reads beyond the signature' if beyond else ''))
with open(OUT,'w',newline='\n',encoding='utf-8') as f:
    f.write('verdict\tva\tname\tsymbol\tsignature_bytes\tcleaned_bytes\tsites_with_that\tsites\tnote\n')
    for r in rows: f.write('%s\t0x%08X\t%s\t%s\t%d\t%d\t%d\t%d\t%s\n'%r)
print('cdecl checked',len(rows),dict(c))
