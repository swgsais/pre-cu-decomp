import sys,re
L=open(sys.argv[1]).read().split('\n='); w=int(sys.argv[2]); n=0
skip=r'sub \w+,\w+; (and \w+,0xff|sar)|; sar \w+,\d$|C <3@YAX|C <_V@YAX|cmp \w+,0x80|C <_M_(erase|clear|de)|push 1; C \[|C <deallocate'
for b in L:
    rows=b.split('\n')[1:]; keep=[]
    for i,r in enumerate(rows):
        if ' CHECK ' in r and '*' in r:
            if re.search(skip,r.split('*')[1]): continue
            u=rows[i+1] if i+1<len(rows) and ' USE ' in rows[i+1] else ''
            if re.search(r'cmp \w+,\[\w+(\+\w+)?\]; je',u) or re.search(r'\*mov\w* (\w+ptr)?\[\w+\],',u): continue
            if re.search(r'je [^;]*;( mov \[[^;]*;)* (t|cmp) \w+,\w+;( mov \w*(ptr)?\[[^;]*;)* \*je',r): continue
            keep+=[r,u]
    if keep:
        n+=1; print('=%d %s'%(n,b.split('\n')[0].lstrip('=').split(' ',1)[1])); print('\n'.join(x[:w] for x in keep))
print(n)
