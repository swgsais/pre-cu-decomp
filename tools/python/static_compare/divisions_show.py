# instructions around each division of the original:  python tools/python/static_compare/divisions_show.py VA...
import sys,os,pefile,capstone,struct,re
pe=pefile.PE(os.environ['SWG_EXE'],fast_load=True); I=bytes(pe.get_memory_mapped_image()); md=capstone.Cs(3,4)
def c(x):
    m=re.search(r'\[(0x[0-9a-f]+)\]',x.op_str)
    if m:
        a=int(m[1],16)-0x400000
        if 0<=a<len(I)-8: return '%s [%.7g]'%(x.mnemonic,struct.unpack('<d' if 'qword' in x.op_str else '<f',I[a:a+(8 if 'qword' in x.op_str else 4)])[0])
    return x.mnemonic+' '+x.op_str.replace('dword ptr ','').replace('qword ptr ','q')
for v in sys.argv[1:]:
    f=int(v,16); L=[]; far=f
    for x in md.disasm(I[f-0x400000:f-0x400000+12000],f):
        L.append(x)
        if x.mnemonic[0]=='j' and x.op_str.startswith('0x') and f<=int(x.op_str,16)<f+12000: far=max(far,int(x.op_str,16))
        if x.mnemonic=='int3' or (x.mnemonic.startswith('ret') or x.mnemonic=='jmp') and x.address>=far: break
    print('==',v,len(L))
    F=[x for x in L if x.mnemonic[0]=='f' and x.mnemonic not in('fnstsw','fxch') or x.mnemonic=='call']
    for i,x in enumerate(F):
        if x.mnemonic.startswith(('fdiv','fidiv')): print('  %X'%x.address,'; '.join(c(y) for y in F[max(0,i-3):i+8]))
