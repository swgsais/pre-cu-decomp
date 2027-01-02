# how the original's callers read a function's result (al, ax, eax) against the declared return type. usage: EXE PAIRS
import sys,re,collections,pefile
from capstone import *
exe,pairs=sys.argv[1:3]
sys.argv=['x',exe,pairs]
pe=pefile.PE(exe,fast_load=True); im=pe.get_memory_mapped_image(); B=0x400000
size={int(l.split(',')[0],16):int(l.split(',')[1]) for l in list(open('data/target/functions.csv'))[1:]}
def rtype(s):
    for m in re.finditer(r'@@(Y[AGI]|[QAIUME][AB][EAIGC]|[SCK][AGI])(.)(.)?',s): return m.group(2)+(m.group(3) or '')
T={}; N={}
for l in open(pairs):
    a,s=l.split(None,1); s=s.strip()
    if s.startswith(('??0','??1','??_')): continue
    t=rtype(s)
    if t: T[int(a,16)]=t; N[int(a,16)]=s
md=Cs(CS_ARCH_X86,CS_MODE_32)
use=collections.defaultdict(collections.Counter); ex={}
for f,n in size.items():
    if n<6: continue
    ins=list(md.disasm(im[f-B:f-B+n],f))
    for j,i in enumerate(ins):
        if i.mnemonic!='call' or not i.op_str.startswith('0x'): continue
        t=int(i.op_str,16)
        if t not in T: continue
        k=None
        for u in ins[j+1:j+9]:
            m=u.mnemonic; o=u.op_str
            if m in('call','ret') or m.startswith('j'): 
                break
            if m in('xor','sub','sbb') and re.match(r'(\w+), \1$',o): break
            if m=='and' and o.startswith('eax, 0xff'): k='al'; break
            if m=='test' and o in('al, al','al, 1'): k='al'; break
            if m=='test' and o=='eax, eax': k='eax'; break
            if m=='test' and o=='ax, ax': k='ax'; break
            if m in('cmp','test','mov','movzx','movsx','and','neg','push','lea','add','sub','fld','fild','dec','inc','or','shl','sar','shr','imul','xor','not','cdq','sete','setne','setg','setl','movsx'):
                src=o if m in('cmp','test','and','neg','push','add','sub','dec','inc','or','shl','sar','shr','imul','not','xor') else (o.split(',',1)[1] if ',' in o else o)
                if m=='xor' and o=='eax, eax': break
                if m=='cdq' or re.search(r'\beax\b',src): k='eax'; break
                if re.search(r'\bax\b',src): k='ax'; break
                if re.search(r'\bal\b',src): k='al'; break
                if re.match(r'(eax|ax|al)\b',o) and m in('mov','lea','movzx','movsx'): break
        if k: use[t][k]+=1; ex.setdefault((t,k),i.address)
W={'_N':'al','_J':'eax','_K':'eax','_S':'ax','_W':'ax','D':'al','E':'al','C':'al','F':'ax','G':'ax','H':'eax','I':'eax','J':'eax','K':'eax','P':'eax','Q':'eax','A':'eax','B':'eax'}
r=[]
for t,c in use.items():
    ty=T[t]; w=W.get(ty[:2] if ty[0]=='_' else ty[0])
    if ty[:2]=='W4': w='eax'
    if not w:
        r.append(('void/struct %s'%ty,t,c)) if ty[0]=='X' else None
        continue
    bad=sum(v for k,v in c.items() if k!=w)
    if bad: r.append((ty+' '+w,t,c))
for k,t,c in sorted(r,key=lambda x:(x[0],x[1])): print('%-12s %08X %-28s ex %s %s'%(k,t,dict(c),' '.join('%s:%08X'%(kk,ex[(t,kk)]) for kk in c),N[t][:100]))
