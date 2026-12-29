# call graph of the objects built without inlining -> build/ob0.pkl : name -> (callees in order, ret bytes, sizes)
# usage: object_calls.py [ob0|obd]
import sys,os,struct,pickle,glob,collections,capstone
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0,'tools/python')
from capstone import x86 as X
def feat(md,code):
    ret=set(); sz=set(); n=0
    for ins in md.disasm(code,0):
        if ins.id==X.X86_INS_INT3: break
        n+=1; o=ins.operands
        if ins.id==X.X86_INS_RET: ret.add(o[0].imm if o else 0)
        elif ins.id==X.X86_INS_IMUL and len(o)==3: sz.add(o[2].imm&0xffffffff)
        elif ins.id==X.X86_INS_PUSH and o[0].type==X.X86_OP_IMM and 8<o[0].imm<0x1000: sz.add(o[0].imm)
        elif ins.id in(X.X86_INS_ADD,X.X86_INS_SUB) and o[1].type==X.X86_OP_IMM and 8<abs(o[1].imm)<0x1000 and o[0].type==X.X86_OP_REG and o[0].reg!=X.X86_REG_ESP: sz.add(abs(o[1].imm))
        elif ins.id in(X.X86_INS_SHL,X.X86_INS_SAR) and len(o)==2 and o[1].type==X.X86_OP_IMM: sz.add(-o[1].imm)
    return tuple(sorted(ret)),tuple(sorted(sz)),n
def one(fs):
    import hook_safety as H
    md=capstone.Cs(3,4); md.detail=True; out={}
    for f in fs:
        b=open(f,'rb').read(); p=H.parse_obj(b)
        if not p: continue
        secs,syms=p; ns=struct.unpack_from('<H',b,2)[0]; op=struct.unpack_from('<H',b,16)[0]
        raw=[struct.unpack_from('<8sIIIIIIHHI',b,20+op+i*40) for i in range(ns)]
        for s in syms:
            if not s: continue
            name,value,sect,typ,cls=s
            if not(sect>0 and cls==2 and raw[sect-1][9]&0x20) or name in out: continue
            _,vs,va,rs,rp,rl,_,nr,_,ch=raw[sect-1]; seq=[]
            for r in range(nr):
                off,sx,t=struct.unpack_from('<IIH',b,rl+r*10)
                if t==0x14 and syms[sx] is not None:
                    seq.append((off,syms[sx][0] if syms[sx][4]==2 else None))
            out[name]=(list(dict.fromkeys(n for _,n in sorted(seq,key=lambda x:x[0]) if n)),)+feat(md,b[rp+value:rp+rs])
    return out
D=sys.argv[1] if len(sys.argv)>1 else 'ob0'
if __name__=='__main__':
    F=sorted(glob.glob('build/%s/*.obj'%D)); C=[F[i::48] for i in range(48)]; G={}
    with ProcessPoolExecutor(12) as X_:
        for d in X_.map(one,C):
            for k,v in d.items(): G.setdefault(k,v)
    pickle.dump(G,open('build/%s.pkl'%D,'wb')); print('functions',len(G),'stl',sum('@_STL@@' in k for k in G))
