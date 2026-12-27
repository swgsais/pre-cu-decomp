#!/usr/bin/env python3
"""Pair overloaded functions with their originals by what they refer to.

usage: hook_overload_match.py <original-exe> <swgclient_recomp.lib> <libsyms.txt> <out.tsv>
       (run from the repository root)

gen_hooks.py cannot pair a registry name that has several reconstructed rows or several library
symbols (overloads share one undecorated name). hook_overload_pairs.py settles a group when
every member has a different `ret N`. This tool takes the groups that are left and compares,
for every unpaired row and every unpaired symbol of a group:

  texts    string literals the function refers to (weight 2)
  callees  paired functions it calls directly
  data     bound data it refers to (global_map.tsv, global_manual.tsv, init_map.tsv, vtable_map.tsv)

A row and a symbol with different single `ret N` values are never paired. The similarity of a
row and a symbol is shared / (shared + unshared), counted over the three sets. A pair is taken
when each is the other's best match, at least MIN_SHARED items are shared, the similarity is at
least MIN_SIM and the next best choice on either side is at least MARGIN lower.
When a group has as many rows as symbols and exactly one of each is left afterwards, that pair
is taken by elimination, unless what the two refer to contradicts it.

Every row is inferred. The ret check and the login gate test it like any other pair.
"""
import sys,os,struct,collections,csv,re,ctypes,pefile,capstone
from capstone import x86 as X
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
dh=ctypes.WinDLL('dbghelp')
def und(s):
    b=ctypes.create_string_buffer(4096); return b.value.decode('latin1') if dh.UnDecorateSymbolName(s.encode(),b,4096,0x1000) else None
EXE,LIB,SYMS,OUT=sys.argv[1:5]
MIN_SHARED=2; MIN_SIM=0.5; MARGIN=0.2; ELIM_MIN=0.3
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
sizes={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv',encoding='utf-8'))}
DATA=[(base+s.VirtualAddress,base+s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData)) for s in pe.sections if not s.Characteristics&0x20]
indata=lambda a:any(lo<=a<hi for lo,hi in DATA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=True
import os; sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); from gen_hooks import plain_ctor
nkey=lambda n:n.replace(' ','').replace('unsignedshort','char16_t')   # as in gen_hooks.py
rows=list(csv.DictReader(open('symbols/functions.csv',encoding='utf-8')))
reg=collections.defaultdict(list)
for r in rows:
    if r['status']=='reconstructed': reg[nkey(r['name'])].append(int(r['va'],16))
syms=[l.split()[1] for l in open(SYMS) if re.match(r'\s+[0-9A-F]{5,8} \?',l)]
by=collections.defaultdict(set)
for s in set(syms):
    n=und(s)
    if n: by[nkey(plain_ctor(n))].add(s)
bad=set(open('data/recomp/pair_bad.txt').read().split())
P={}
for l in open('build/hooks/pairs.txt'):
    a,n=l.split()[:2]
    if n not in bad: P[n]=int(a,16)
# our own earlier rows are not evidence for themselves: drop them and decide again
if os.path.exists(OUT):
    for l in open(OUT,encoding='utf-8').read().splitlines()[1:]:
        c=l.split('\t')
        if P.get(c[1])==int(c[0],16): del P[c[1]]
PA=set(P.values())
G={}
g=[l.rstrip('\n').split('\t') for l in open('data/recomp/global_map.tsv')][1:]
dup=collections.Counter(r[1] for r in g)
for r in g:
    if dup[r[1]]==1 and int(r[3])==0: G[r[0]]=int(r[1],16)
for f in ('global_manual.tsv','init_map.tsv','text_map.tsv','vtable_map.tsv'):
    p=os.path.join('data','recomp',f)
    if os.path.exists(p):
        for l in open(p,encoding='utf-8').read().splitlines()[1:]:
            c=l.split('\t'); G[c[0]]=int(c[1],16)
BA=set(G.values())
amb={n for n,v in reg.items() if n in by and (len(v)>1 or len(by[n])>1)}
want={s for n in amb for s in by[n] if s not in P}
def cstr(va):
    try: d=pe.get_data(va-base,96)
    except Exception: return None
    e=d.find(b'\0')
    if e<4: return None
    t=d[:e]
    return t.decode('latin1') if all(32<=c<127 or c in (9,10,13) for c in t) else None
def ofeat(va):
    rets=set(); calls=set(); data=set(); texts=set(); end=va+sizes[va]
    for ins in md.disasm(pe.get_data(va-base,sizes[va]),va):
        if ins.id==X.X86_INS_INT3: break
        if ins.id==X.X86_INS_RET: rets.add(ins.operands[0].imm if ins.operands else 0); continue
        for op in ins.operands:
            if op.type==X.X86_OP_IMM:
                t=op.imm&0xffffffff
                if ins.id in (X.X86_INS_CALL,X.X86_INS_JMP):
                    if (ins.id==X.X86_INS_CALL or not va<=t<end) and t in PA: calls.add(t)
                elif indata(t):
                    s=cstr(t)
                    if s is not None and t not in BA: texts.add(s)
                    elif t in BA: data.add(t)
            elif op.type==X.X86_OP_MEM and op.mem.base==0 and op.mem.index==0:
                t=op.mem.disp&0xffffffff
                if t in BA: data.add(t)
    return rets,calls,data,texts
L={}
for mname,body in H.members(LIB):
    p=H.parse_obj(body)
    if not p: continue
    secs,sy=p
    nsec=struct.unpack_from('<H',body,2)[0]; optsz=struct.unpack_from('<H',body,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',body,20+optsz+i*40) for i in range(nsec)]
    lit={}
    for s in sy:
        if s and s[2]>0 and s[0].startswith('??_C@_0') and not raw[s[2]-1][9]&0x20:
            r=raw[s[2]-1]; lit[s[0]]=body[r[4]+s[1]:r[4]+r[3]].split(b'\0')[0].decode('latin1')
    for s in sy:
        if not s: continue
        name,value,sect,typ,cls=s
        if not (sect>0 and cls==2 and name in want and raw[sect-1][9]&0x20) or name in L: continue
        _,vs,va,rawsz,rawptr,relptr,_,nrel,_,_=raw[sect-1]
        rets=set()
        for ins in md.disasm(body[rawptr+value:rawptr+rawsz],0):
            if ins.id==X.X86_INS_INT3: break
            if ins.id==X.X86_INS_RET: rets.add(ins.operands[0].imm if ins.operands else 0)
        calls=set(); data=set(); texts=set()
        for k in range(nrel):
            off,sx,t=struct.unpack_from('<IIH',body,relptr+k*10)
            if not sy[sx]: continue
            n=sy[sx][0]
            if t==0x14:
                if n in P and n!=name: calls.add(P[n])
            elif n in lit:
                if len(lit[n])>=4: texts.add(lit[n])
            elif n in G: data.add(G[n])
        L[name]=(rets,calls,data,texts,rawsz-value)
def sim(o,l):
    if len(o[0])==1 and len(l[0])==1 and o[0]!=l[0]: return None,0     # different argument bytes
    sh=2*len(o[3]&l[3])+len(o[1]&l[1])+len(o[2]&l[2])
    un=2*len(o[3]^l[3])+len(o[1]^l[1])+len(o[2]^l[2])
    return (sh/(sh+un) if sh+un else 0.0),sh
res=collections.Counter(); out=[]
for n in sorted(amb):
    R=[v for v in reg[n] if v not in PA and v in sizes]; S=[s for s in by[n] if s not in P and s in L]
    if not R or not S: continue
    equal=len([v for v in reg[n] if v in sizes])==len(by[n])
    O={v:ofeat(v) for v in R}
    M={(v,s):sim(O[v],L[s]) for v in R for s in S}
    took=[]
    for v in R:
        c=sorted(((M[(v,s)][0],s) for s in S if M[(v,s)][0] is not None),reverse=True)
        if not c: continue
        best,s=c[0]; sh=M[(v,s)][1]
        if sh<MIN_SHARED or best<MIN_SIM: continue
        if len(c)>1 and c[1][0]>best-MARGIN: continue
        other=sorted((M[(v2,s)][0] for v2 in R if v2!=v and M[(v2,s)][0] is not None),reverse=True)
        if other and other[0]>best-MARGIN: continue
        took.append((v,s,'refers to the same things: %d shared, similarity %.2f'%(sh,best)))
    tv={v for v,_,_ in took}; ts={s for _,s,_ in took}
    if len(ts)!=len(took): res['conflict']+=1; continue
    rv=[v for v in R if v not in tv]; rs=[s for s in S if s not in ts]
    if equal and len(rv)==1 and len(rs)==1:
        q,sh=M[(rv[0],rs[0])]
        o=O[rv[0]]; l=L[rs[0]]
        evid=bool(o[1]|o[2]|o[3]) and bool(l[1]|l[2]|l[3])
        if q is not None and (not evid or q>=ELIM_MIN):
            took.append((rv[0],rs[0],'last unpaired row and symbol of its name group'+(', similarity %.2f'%q if evid else '')))
    for v,s,e in took: out.append((v,s,e)); res['by elimination' if e.startswith('last') else 'by references']+=1
    if not took: res['groups left']+=1
with open(OUT,'w',newline='\n',encoding='utf-8') as f:
    f.write('va\tsymbol\tevidence\n')
    for v,s,e in sorted(out): f.write('0x%08X\t%s\t%s\n'%(v,s,e))
print('overload match: groups',len(amb),dict(res),'pairs',len(out))
