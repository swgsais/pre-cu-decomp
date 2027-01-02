# classify the rows of f492: original zero / copy zero / both set
import re,collections
C=collections.Counter(); out=[]
for l in open('build/start_values.txt'):
    h,r=l.rstrip('\n').split(': ',1) if ': +' in l else l.rsplit(': ',1)
    k=set()
    for m in re.finditer(r'\+[0-9A-F]+:(\S+)/(\S+)',r):
        k.add('o0' if m[1]=='0' else 'c0' if m[2]=='0' else 'both')
    k='+'.join(sorted(k)); C[k]+=1
    if 'both' in k or k=='o0': out.append(k+' '+l)
print(C); open('build/start_values_rows.txt','w').writelines(out)
