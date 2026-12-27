#!/usr/bin/env python3
"""Place string and StringId variables in the original by the texts their initialisers copy.

usage: hook_text_map.py <original-exe> <swgclient_recomp.lib> <pairs.txt> <out.tsv>   (run from the repository root)

Observed in the original: the start-up function of a std::string or StringId variable refers to its
literal texts, in order, and to one piece of zero-filled data, the variable. Our library has one
dynamic initialiser per variable (??__E<symbol>@@YAXXZ) with the same literals.

Constants declared in headers have one copy for each source file that includes the header, so one
text list has many addresses. The copy that belongs to a function is the one its original refers to:
a symbol is placed when the originals of its paired users refer to one of the addresses (how = used).
A constant that no paired user touches may take any copy, because all of them hold the same value
(how = text); that is not done for variables that can change.

out: symbol <TAB> original va <TAB> texts <TAB> how <TAB> users that agree / users <TAB> copies in the original
"""
import sys,os,struct,collections,csv,re
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
EXE,LIB,PAIRS,OUT=sys.argv[1:5]
import pefile
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase; I=pe.get_memory_mapped_image()
sec={s.Name.rstrip(b'\0').decode():(base+s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData) for s in pe.sections}
RD=sec['.rdata'][0]; D0=sec['.data'][0]; BSS=D0+sec['.data'][2]; END=D0+sec['.data'][1]
SIZE={int(r['va'],16):int(r['size']) for r in csv.DictReader(open('data/target/functions.csv'))}
MD=Cs(CS_ARCH_X86,CS_MODE_32); MD.detail=True
def refs(v):
    """data addresses a function refers to, in order"""
    R=[]
    for i in MD.disasm(bytes(I[v-base:v-base+SIZE.get(v,64)]),v):
        for o in i.operands:
            x=(o.imm if o.type==X86_OP_IMM else o.mem.disp if o.type==X86_OP_MEM else 0)&0xffffffff
            if RD<=x<END: R.append(x)
    return R
def cstr(a):
    e=I.find(b'\0',a-base,a-base+256); x=bytes(I[a-base:e]) if e>=0 else b''
    return x.decode('latin1') if x and all(32<=c<127 for c in x) else None
def canon(L):
    # 'basic_string' is the text of the length check, and our compiler copies a very short text
    # (the table name "ui") without a literal
    L=[x for x in L if x not in ('basic_string','ui')]
    L=[x for i,x in enumerate(L) if i==0 or L[i-1]!=x]
    return tuple([x for x in L if len(x)>4] or L)
SID=next(int(r['va'],16) for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8')) if r['name']=='StringId::StringId' and 'char' in r['evidence']+r['va'] or r['va'].lower().endswith('0118b910'))
def calls(v,t):
    b=bytes(I[v-base:v-base+SIZE[v]])
    return any(b[i]==0xE8 and v+i+5+struct.unpack_from('<i',b,i+1)[0]==t for i in range(len(b)-4))
ORIG=collections.defaultdict(set)
for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8')):
    if 'static_init' not in r['name'] and not re.search(r'_2005_[0-9A-Fa-f]{8}$',r['name']): continue
    v=int(r['va'],16)
    if SIZE.get(v,0)>0x400: continue
    R=refs(v); dst=[x for x in R if x>=BSS]; txt=canon([t for t in (cstr(x) for x in R if x<BSS) if t])
    if dst and txt and max(dst)-min(dst)<=28: ORIG[calls(v,SID),txt].add(min(dst))
PAIR=collections.defaultdict(list)
for l in open(PAIRS):
    v,s=l.split()[:2]; PAIR[s].append(int(v,16))
OURS={}; USE=collections.defaultdict(set)
KIND=re.compile(r'(VStringId@@|V\?\$basic_string@DV\?\$char_traits@D@_STL@@V\?\$allocator@D@2@@_STL@@)[AB]$')
for mname,body in H.members(LIB):
    p=H.parse_obj(body)
    if not p: continue
    secs,syms=p
    nsec=struct.unpack_from('<H',body,2)[0]; optsz=struct.unpack_from('<H',body,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',body,20+optsz+i*40) for i in range(nsec)]
    lit={}; own=collections.defaultdict(list)
    for s in syms:
        if not s or s[2]<=0: continue
        r=raw[s[2]-1]
        if s[0].startswith('??_C@') and not r[9]&0x20:
            lit[s[0]]=body[r[4]+s[1]:r[4]+r[3]].split(b'\0')[0].decode('latin1')
        elif r[9]&0x20 and s[0].startswith('?'): own[s[2]-1].append(s[0])
    for k,names in own.items():
        if len(names)!=1: continue
        n=names[0]; r=raw[k]; init=n.startswith('??__E') and n.endswith('@@YAXXZ'); txt=[]
        if not init and n not in PAIR: continue
        for j in range(r[7]):
            off,sx,t=struct.unpack_from('<IIH',body,r[5]+j*10)
            if not syms[sx]: continue
            m=syms[sx][0]
            if init:
                if m in lit: txt.append((off,lit[m]))
            elif KIND.search(m): USE[m].add(n)
        if init and txt: OURS.setdefault(n[5:-7],set()).add(canon([t for _,t in sorted(txt)]))
# an initialiser names its variable without the type: find the full symbol through the users
SHORT={re.sub(r'@@[0-3](V.*)$','',m)[1:]:m for m in USE}
VOTE={l.split('\t')[0]:int(l.split('\t')[1],16) for l in open('data/recomp/global_map.tsv',encoding='utf-8').read().splitlines()[1:]}
VG=set(VOTE)
if os.path.exists(OUT):   # keep the choice of the last run
    for l in open(OUT,encoding='utf-8').read().splitlines()[1:]: c=l.split('\t'); VOTE.setdefault(c[0],int(c[1],16))
known={}
for f in ('data/recomp/global_manual.tsv',):
    for l in open(f,encoding='utf-8').read().splitlines()[1:]: c=l.split('\t'); known[c[0]]=int(c[1],16)
MISS=[]; NOI=[]; TAKEN=set(); RF={}; out=[]; stat=collections.Counter()
for m,us in sorted(USE.items()):
    k=OURS.get(m) or OURS.get(m[1:]) or OURS.get(re.sub(r'@@[0-3](?:V.*)$','',m[1:]))
    if not k or len(k)!=1: stat['no own initialiser with a text']+=1; NOI.append(m); continue
    txt=next(iter(k)); A=ORIG.get(('VStringId@@' in m,txt))
    if not A:
        stat['text not in the original']+=1; MISS.append((m,txt,sorted(PAIR[u][0] for u in us)[:3])); continue
    c=collections.Counter(); n=0
    for u in us:
        for v in PAIR[u]:
            if v not in RF: RF[v]=set(refs(v))
            n+=1
            for a in RF[v]&A: c[a]+=1
    if c:
        # constants of one file with the same text: keep the vote, else take one no other symbol has
        a,g=sorted(c.items(),key=lambda x:(-x[1],x[0]!=VOTE.get(m),x[0] in TAKEN,x[0]))[0]; TAKEN.add(a); out.append((m,a,txt,'used',g,n,len(A)))
    elif m in VG: stat['left to the votes']+=1; continue
    elif m.endswith('B'): out.append((m,min(A),txt,'text',0,n,len(A)))
    else: stat['variable, no user refers to it']+=1; continue
    stat[out[-1][3]]+=1
    if m in known and known[m]!=out[-1][1]: stat['placed by hand elsewhere']+=1
with open(OUT,'w',newline='\n',encoding='utf-8') as f:
    f.write('symbol\tva\ttexts\thow\tagree\tcopies\n')
    for m,a,t,h,g,n,k in sorted(out,key=lambda r:(r[1],r[0])): f.write('%s\t0x%08X\t%s\t%s\t%d/%d\t%d\n'%(m,a,' | '.join(t),h,g,n,k))
print('original text lists',len(ORIG),'| ours',len(OURS),'used',len(USE),dict(stat))
if os.environ.get('TEXT_MISS'):
    with open(os.environ['TEXT_MISS'],'w',encoding='utf-8') as f:
        for m,t,us in MISS: f.write('%s\t%s\t%s\n'%(m,' | '.join(t),' '.join('%08X'%u for u in us)))
        for m in NOI: f.write('-\t%s\n'%m)
