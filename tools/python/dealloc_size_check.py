# element size of every allocator::deallocate, original against ours, by reading the multiplication
# needs build/ob0code.pkl from effectmatch/object_code.py; prints only what differs
import os,pickle,sys,re
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
im=pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image()
sys.path.insert(0,'tools/python'); from gen_hooks import undecorate as U
ob=pickle.load(open('build/ob0code.pkl','rb')); cs=Cs(CS_ARCH_X86,CS_MODE_32)
def size(b,a=0):
    R={}; s=None                                  # register -> multiple of the count
    num=lambda t:int(t,0)
    for i in cs.disasm(bytes(b),a):
        o=[x.strip() for x in i.op_str.split(',')]; m=i.mnemonic
        if m=='mov' and o[1] in('dword ptr [ebp + 0xc]','dword ptr [esp + 8]'): R[o[0]]=1
        elif m=='mov' and o[1] in R: R[o[0]]=R[o[1]]
        elif m=='imul' and len(o)==3: R[o[0]]=(1 if 'ptr [' in o[1] else R.get(o[1],0))*num(o[2])
        elif m=='shl' and o[0] in R: R[o[0]]<<=num(o[1])
        elif m=='add' and o[0] in R and o[0]==o[1]: R[o[0]]*=2
        elif m=='sub' and o[0] in R and o[1] in R: R[o[0]]-=R[o[1]]
        elif m=='add' and o[0] in R and o[1] in R: R[o[0]]+=R[o[1]]
        elif m=='lea' and o[0].startswith('e'):
            t=0
            for q in o[1].strip('[]').split('+'):
                q=q.strip().split('*'); r=R.get(q[0])
                if r is None: t=None; break
                t+=r*(num(q[1]) if len(q)>1 else 1)
            if t: R[o[0]]=t
        elif m=='cmp' and o[-1]=='0x80' or m=='push' and o[0] in R and o[0]!='ebp': return R.get(o[0])
        elif m=='push' and o[0] in('dword ptr [ebp + 0xc]','dword ptr [esp + 8]'): return 1
        elif m in('ret','call'): return s
live={int(l,16) for l in open('data/recomp/hook_allow.txt')}; n=0
if __name__=='__main__':
    for l in open('build/hooks/pairs.txt'):
        v,u=l.split()[:2]; v=int(v,16)
        if u.startswith('?deallocate@?$allocator@') and u in ob:
            a=size(im[v-0x400000:v-0x400000+80],v); b=size(ob[u][0][:80]); n+=1
            if a!=b: print('%X'%v,'live' if v in live else '-',a,b,U(u)[:150])
    print(n)
