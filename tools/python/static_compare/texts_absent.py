# of build/texts.txt: texts that do not exist at all in the other program, then the rest
import ast,os,collections
A=open(os.environ['SWG_EXE'],'rb').read(); B=open('build/recomp_stl/Release/swgrecomp.dll','rb').read()
def has(img,t):
    b=t[2:].encode('utf-16le')+b'\0\0' if t.startswith('L:') else b'\0'+t.encode('latin1')+b'\0'
    return b in img
def clean(t): return len(t)>=4 and all(ord(c)<127 for c in t) and sum(c.isalnum() or c in ' _' for c in t)>len(t)*.6 and t not in('basic_string',)
X=collections.OrderedDict(); rest=[]
for l in open('build/texts.txt',encoding='utf-8'):
    v,x,y,s=l.rstrip('\n').split('\t')
    for side,L,img in(('O',ast.literal_eval(x),B),('C',ast.literal_eval(y),A)):
        for t in L:
            if not clean(t): continue
            if not has(img,t): X.setdefault((side,t),[]).append((v,s))
            else: rest.append((v,side,t,s))
with open('build/texts_absent.txt','w',encoding='utf-8') as f:
    for (side,t),w in X.items(): f.write('%s %r | %d %s\n'%(side,t[:400],len(w),' '.join(a+' '+b[:50] for a,b in w[:2])))
with open('build/texts_absent_rev.txt','w',encoding='utf-8') as f:
    for v,side,t,s in rest: f.write('%s %s %r %s\n'%(v,side,t[:200],s[:60]))
print(len(X),len(rest))
