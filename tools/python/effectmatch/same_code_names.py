# same_code_names.py EXE PAIRS
# library functions of the original whose code is the same apart from addresses and constants should be members of the same name.
# Each line: how often, the name, the name most of the group has, then addresses with (functions of this name/of the other name).
# Reads only the original. Names that differ by convention (`find` and `_M_find`, `pair` and `make_pair`) are listed too.
import re,sys,collections,capstone,pefile
md=capstone.Cs(3,4); im=pefile.PE(sys.argv[1],fast_load=True).get_memory_mapped_image()
def kind(n):
    m=re.match(r'\?\?\$(\w+)@',n) or re.match(r'\?(\w+)@\?\$(\w+)@',n) or re.match(r'(\?\?_?\w)\?\$(\w+)@',n)
    return '::'.join(reversed([x for x in m.groups() if x])) if m else None
def key(rva):
    far=rva; out=[]; n=0
    for x in md.disasm(bytes(im[rva:rva+1500]),rva):
        o=x.op_str; rel=''
        if x.mnemonic[0]=='j' and o.startswith('0x'):
            t=int(o,16)
            if rva<=t<rva+1500: far=max(far,t); rel='+%X'%(t-rva)
        o=re.sub(r'0x[0-9a-f]+|(?<![a-z(\w])\d+','#',o)
        out.append(x.mnemonic+' '+o+rel); n+=1
        if (x.mnemonic.startswith('ret') or x.mnemonic=='jmp') and x.address>=far: break
    return n,'|'.join(out)
G=collections.defaultdict(list)
for l in open(sys.argv[2]):
    va,s=l.split()[:2]
    if '_STL@@' not in s: continue
    k=kind(s)
    if not k: continue
    n,c=key(int(va,16)-0x400000)
    if n>=14: G[c].append((va[2:],k,s))
c=collections.Counter(); odd=[]
for m in G.values():
    ks=collections.Counter(x[1] for x in m)
    if len(ks)<2: continue
    top,nt=ks.most_common(1)[0]
    for x in m:
        if x[1]!=top: c[x[1],top]+=1; odd.append((x[1],top,nt,ks[x[1]],x[0],x[2]))
print(len(G),'groups',sum(map(len,G.values())),'functions',len(odd),'with another name',file=sys.stderr)
ex={}
for o in odd: ex.setdefault((o[0],o[1]),[]).append('%s(%d/%d)'%(o[4],o[3],o[2]))
for k,v in sorted(c.items(),key=lambda t:-t[1]): print(v,*k,' '.join(ex[k][:4]))
