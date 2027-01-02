# this_use.py EXE DLL MAP PAIRS
# Does each side read ecx (the object of a member function) before writing it? A pair where only one side does is wrong: a static
# `install` that looks like a constructor, a member function paired with a helper that takes no object, and so on.
# `push ecx` is reported as "maybe": it can pass the object on or only make room for a local. Follows branches, and calls three deep.
# The second part lists constructors whose original does not leave its object in eax, which every constructor must.
import collections,re,sys,capstone,pefile
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
ei=pefile.PE(sys.argv[1],fast_load=True).get_memory_mapped_image()
dl=pefile.PE(sys.argv[2],fast_load=True); di=dl.get_memory_mapped_image(); db=dl.OPTIONAL_HEADER.ImageBase
M={}; pro=set()
for l in open(sys.argv[3],encoding='latin1'):
    m=re.match(r'\s*0001:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s',l)
    if m:
        M.setdefault(m[1],int(m[2],16))
        if m[1].startswith('__EH_prolog'): pro.add(int(m[2],16))
def use(img,ba,a,hop=0):
    seen=set(); todo=[a]; res='none'; n=0
    while todo:
        x=todo.pop()
        while x not in seen and n<400:
            seen.add(x); i=next(md.disasm(bytes(img[x-ba:x-ba+16]),x),None); n+=1
            if i is None: break
            k,o=i.mnemonic,i.op_str; p=o.split(', ')
            if k=='push' and o=='ecx': res='maybe'
            elif k=='lea' and o in('ecx, [ecx]','ecx, [ecx + 0]'): pass                           # filler
            elif k=='call':
                t=int(o,16) if o.startswith('0x') else 0
                if t in pro: x=i.address+i.size; continue
                if 'ecx' in o or hop<3 and ba<=t<ba+len(img) and use(img,ba,t,hop+1)=='this': return 'this'
                break
            elif re.search(r'\becx\b|\bc[lx]\b|\bch\b',o):
                w=p[0] in('ecx','cx','cl','ch')
                if w and k in('mov','lea','movzx','movsx') and not re.search(r'\be?c[xlh]\b',', '.join(p[1:])): break
                if w and k in('xor','sub','sbb') and p[0]==p[-1] or k=='or' and p[-1]=='0xffffffff' and w or k=='and' and p[-1]=='0' and w or w and k=='pop': break
                return 'this'
            elif k.startswith('rep'): return 'this' if False else res
            if k.startswith('ret') or k=='jmp' and not o.startswith('0x'): break
            if k=='jmp': x=int(o,16); continue
            if k[0]=='j': todo.append(int(o,16))
            x=i.address+i.size
    return res
def returns_object(a,lim=20000):
    far=a; hold={'ecx'}; ok=None
    for x in md.disasm(bytes(ei[a-0x400000:a-0x400000+lim]),a):
        k,o=x.mnemonic,x.op_str; p=[q.replace('dword ptr ','') for q in o.split(', ')]
        if k[0]=='j' and o.startswith('0x') and a<=int(o,16)<a+lim: far=max(far,int(o,16))
        if k.startswith('ret'):
            ok=ok or 'eax' in hold
            if x.address>=far: break
        elif k=='jmp' and x.address>=far: break
        elif k=='mov': (hold.add if p[1] in hold else hold.discard)(p[0])
        elif k=='call': hold-={'eax','ecx','edx'}
        elif k not in('cmp','test','push') and k[0] not in 'jf': hold.discard({'al':'eax','ax':'eax','ah':'eax','cl':'ecx','dl':'edx','bl':'ebx'}.get(p[0],p[0]))
    return bool(ok)
c=collections.Counter()
for l in open(sys.argv[4]):
    v,s=l.split()[:2]; a=int(v,16)
    if s.startswith('??0') and not returns_object(a): print(v,'constructor that does not return its object',s[:150])
    if s not in M: continue
    q=use(ei,0x400000,a),use(di,db,M[s]); c[q]+=1
    if q[0]!=q[1]: print(v,'original',q[0],'ours',q[1],s[:150])
print(dict(c),file=sys.stderr)
