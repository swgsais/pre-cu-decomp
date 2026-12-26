#!/usr/bin/env python3
"""Place UILowerString constants in the original by the text their static initialiser hashes.

usage: hook_init_map.py <original-exe> <swgclient_recomp.lib> <out.tsv>   (run from the repository root)

Observed in the original: the initialiser of a UILowerString constant is
    push <text>; mov ecx, <constant>; mov dword ptr [<constant>], 0; call UILowerString::updateHash
so every such body gives one (constant address, text) pair. Our library has one dynamic initialiser
per constant (??__E<symbol>@@YAXXZ) that references the text literal.

A UILowerString holds nothing but the case-insensitive CRC of its text (see UILowerString.h), so two
constants made from the same text hold the same value. Our constants are therefore paired with the
original's by text alone: a constant that data/recomp/global_map.tsv already places on an address
with the same text keeps it, the rest are paired one to one in address order. Which of several
same-text constants a symbol gets does not change what a reader sees; the pairing is still an
inference about identity, only the value is certain.

out: symbol <TAB> original va <TAB> text <TAB> how (vote|text) <TAB> same-text constants in the original
"""
import sys,os,struct,collections,csv,pefile
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__))); import hook_safety as H
EXE,LIB,OUT=sys.argv[1:4]
pe=pefile.PE(EXE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
upd=[int(r['va'],16) for r in csv.DictReader(open('symbols/functions.csv',encoding='utf-8')) if r['name']=='UILowerString::updateHash']
assert len(upd)==1, upd
upd=upd[0]
def cstr(va):
    try: d=pe.get_data(va-base,128)
    except Exception: return None
    e=d.find(b'\0')
    return d[:e].decode('latin1') if e>=0 else None
ORIG=collections.defaultdict(list); sites=0
for s in pe.sections:
    if not s.Characteristics&0x20: continue
    d=s.get_data(); va0=base+s.VirtualAddress; i=0
    while True:
        i=d.find(b'\xE8',i)
        if i<0: break
        if i+5<=len(d) and (va0+i+5+struct.unpack_from('<i',d,i+1)[0])&0xffffffff==upd:
            sites+=1
            p=d[i-20:i]
            if i>=20 and p[0]==0x68 and p[5]==0xB9 and p[10:12]==b'\xC7\x05' and p[16:20]==b'\0\0\0\0' and p[6:10]==p[12:16]:
                t=cstr(struct.unpack_from('<I',p,1)[0])
                if t is not None: ORIG[t.lower()].append(struct.unpack_from('<I',p,6)[0])
        i+=1
OURS=collections.defaultdict(list); TEXT={}
for mname,body in H.members(LIB):
    p=H.parse_obj(body)
    if not p: continue
    secs,syms=p
    nsec=struct.unpack_from('<H',body,2)[0]; optsz=struct.unpack_from('<H',body,16)[0]
    raw=[struct.unpack_from('<8sIIIIIIHHI',body,20+optsz+i*40) for i in range(nsec)]
    lit={}
    for s in syms:
        if s and s[2]>0 and s[0].startswith('??_C@') and not raw[s[2]-1][9]&0x20:
            r=raw[s[2]-1]; lit[s[0]]=body[r[4]+s[1]:r[4]+r[3]].split(b'\0')[0].decode('latin1')
    for s in syms:
        if not s or s[2]<=0 or not s[0].startswith('??__E') or not s[0].endswith('@@YAXXZ'): continue
        tgt=s[0][5:-7]
        if 'VUILowerString@@' not in tgt: continue
        r=raw[s[2]-1]; texts=[]; hasupd=False
        for k in range(r[7]):
            off,sx,t=struct.unpack_from('<IIH',body,r[5]+k*10)
            if not syms[sx]: continue
            n=syms[sx][0]
            if n in lit: texts.append(lit[n])
            elif n.startswith('?updateHash@UILowerString@@'): hasupd=True
        if len(texts)==1 and hasupd and tgt not in TEXT:
            TEXT[tgt]=texts[0]; OURS[texts[0].lower()].append(tgt)
VOTE={}
rows=[l.rstrip('\n').split('\t') for l in open('data/recomp/global_map.tsv')][1:]
for r in rows:
    if int(r[3])==0: VOTE[r[0]]=int(r[1],16)
out=[]; stat=collections.Counter()
for t,us in sorted(OURS.items()):
    free=sorted(ORIG.get(t,[])); n=len(free); left=[]
    for u in sorted(us):
        if VOTE.get(u) in free: free.remove(VOTE[u]); out.append((u,VOTE[u],TEXT[u],'vote',n)); stat['vote']+=1
        else:
            if u in VOTE: stat['vote on another text']+=1
            left.append(u)
    for u in left:
        if free: out.append((u,free.pop(0),TEXT[u],'text',n)); stat['text']+=1
        else: stat['no original with this text' if not n else 'more of ours than originals']+=1
with open(OUT,'w',newline='\n',encoding='utf-8') as f:
    f.write('symbol\tva\ttext\thow\tsame_text\n')
    for u,a,t,h,n in sorted(out,key=lambda r:r[1]): f.write('%s\t0x%08X\t%s\t%s\t%d\n'%(u,a,t,h,n))
print('updateHash call sites',sites,'original constants',sum(len(v) for v in ORIG.values()),'texts',len(ORIG),'| ours',len(TEXT),dict(stat))
