# how each bound global is used, original against copy: kinds of access, stored constants, order of first use
#   python tools/python/static_compare/variable_use.py EXE DLL MAP PAIRS
import os
import re,sys,struct,collections,concurrent.futures
exec(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'signed_float_constants.py')).read().split('\ndef scan(w,f):')[0].replace('sys.argv+=[]; ',''))
LO,HI=0x184D000,0x19BD000
import bisect
B=sorted((int(a,16)+0x10000000,int(s,16),int(v,16)) for a,s,v in (l.split() for l in open('build/hooks/bind.txt'))); BA=[b[0] for b in B]
def tr(w,a):
    if w==0: return a
    i=bisect.bisect_right(BA,a)-1
    return B[i][2]+a-B[i][0] if i>=0 and a<B[i][0]+max(B[i][1],1) else 0
def refs(w,f):
    im,base,memo=G[w]; R=[]; far=f; ST=starts(w)
    for x in G['md'].disasm(im[f-base:f-base+16000],f):
        o=x.mnemonic; s=x.op_str
        for m in re.finditer(r'(?:(byte|word|dword|qword|xmmword|tbyte) ptr )?(?:([a-z]s):)?\[([^\]]*?)(0x[0-9a-f]+)\]|\b(0x[0-9a-f]+)\b',s):
            a=tr(w,int(m[4] or m[5],16))
            if not LO<=a<HI: continue
            if m[4]:
                if m[3] and not m[3].rstrip().endswith('+'): continue
                z={'byte':'B','word':'W','dword':'D','qword':'Q'}.get(m[1],'P')
                if o=='lea': k='P'
                elif o[0]=='f' and not o.startswith('fi'): k='F' if z=='D' else 'Q'
                elif o.startswith('fi'): k='D'
                else: k=z
                if m[3]: k+='[]'
                st=s.startswith(m[0]) and o in('mov','fstp','fst','and','or','inc','dec','add','sub','xor')
                v=''
                if st:
                    mm=re.search(r', (0x[0-9a-f]+|\d+)$',s)
                    if o=='mov' and mm: v=int(mm[1],16 if mm[1].startswith('0x') else 10)
                R.append((a,k,'s' if st else 'l',v))
            elif o!='call' and o[0]!='j': R.append((a,'P','a',''))
        if o[0]=='j' and s.startswith('0x') and f<=int(s,16)<f+16000 and int(s,16) not in ST: far=max(far,int(s,16))
        if o=='int3': break
        if (o.startswith('ret') or o=='jmp') and x.address>=far: break
    return R
def one(L):
    if not G: load()
    return [(v,refs(0,v),refs(1,c)) for v,c in L]
if __name__=='__main__':
    load(); live={l.strip().upper() for l in open('build/_livel.txt')}; L=[]
    for l in open(PAIRS):
        v=int(l[2:10],16)
        if '%08X'%v in live and v in G['o2c']: L.append((v,min(G['o2c'][v])))
    P=[L[i::48] for i in range(48)]; R=[]
    with concurrent.futures.ProcessPoolExecutor(10) as ex:
        for r in ex.map(one,P): R+=r
    import pickle; pickle.dump(R,open('build/variable_use.pkl','wb')); print(len(L),sum(1 for r in R if r[1] or r[2]))
