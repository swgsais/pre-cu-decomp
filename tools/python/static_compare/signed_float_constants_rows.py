# rows of f488 whose constants are not explained by folding (x*y, x/y, 1/x, x*pi/180 ...)
import re,math
def near(a,b): return b and abs(a/b-1)<3e-5
def expl(x,S):
    T=[y for y in S]+[math.pi,2*math.pi,math.pi/2,180.0,1.0,2.0,0.5]
    for a in T:
        for s in (1,-1):
            if near(x,s*a) and a in S or near(x,s/a): return True
        for b in T:
            if near(abs(x),abs(a*b)) or near(abs(x),abs(a/b)) or near(abs(x),abs(a+b)) or a!=b and near(abs(x),abs(a-b)): return True
    return x in(4294967296.0,4295000000.0)
n=0
for l in open('build/signed_float_constants.txt'):
    m=re.match(r'(\w+) (\S+) O \[(.*?)\] C \[(.*?)\] (.*) ALL \[(.*)\]',l)
    o=[float(x) for x in m[3].split(', ') if x]; c=[float(x) for x in m[4].split(', ') if x]
    al=[float(x) for x in m[6].split(', ') if x]; ao=[x for x in al if x not in c]; ac=[x for x in al if x not in o]
    o2=[x for x in o if not expl(x,ac) and abs(x)!=1]; c2=[x for x in c if not expl(x,ao) and abs(x)!=1]
    if o2 or c2: n+=1; print(m[1],'O',o2,'C',c2,m[5][:70])
print(n)
