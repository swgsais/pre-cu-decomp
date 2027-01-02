# address of every global named by its start-up or clean-up function -> build/gnames.tsv
import os,re,csv,collections,pefile,capstone
B=0x400000; im=bytes(pefile.PE(os.environ['SWG_EXE'],fast_load=True).get_memory_mapped_image()); md=capstone.Cs(3,4); md.skipdata=True
sz={int(l.split(',')[0],16):int(l.split(',')[1]) for l in open('data/target/functions.csv').read().split('\n')[1:] if l}
c=collections.defaultdict(set)
for r in csv.reader(open('symbols/functions.csv',encoding='utf-8')):
    m=re.match(r'(.*)::(static_init_body|static_dtor)$',r[1]) if r[0].startswith('0x') else None
    a=int(r[0],16) if m else 0
    if a in sz:
        for x,z,mm,o in md.disasm_lite(im[a-B:a-B+sz[a]],a):
            if mm=='mov' and o.startswith('ecx, 0x'):
                v=int(o[5:],16)
                if 0x184D000<=v<0x19BD000: c[v].add(m[1])
with open('build/gnames.tsv','w') as f:
    for v in sorted(c): print('%08X\t%s'%(v,'|'.join(sorted(c[v]))),file=f)
print(len(c))
