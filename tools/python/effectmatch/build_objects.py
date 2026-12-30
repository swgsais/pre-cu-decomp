# build_objects.py <dir> [od] : every built unit compiled without inlining; the objects only serve to match functions
import sys,os,subprocess,shutil
from concurrent.futures import ThreadPoolExecutor
FL=['/Od','/Ob0','/Gy'] if 'od' in sys.argv else ['/O1','/Ob0','/Oy-','/Gy']   # od: also keeps calls to empty functions
D=sys.argv[1]; os.makedirs(D,exist_ok=True)
u=[l.strip() for l in open('build/_u.txt') if l.strip().endswith('.cpp')]
env=dict(os.environ)
t=subprocess.run('"'+os.environ['ProgramFiles(x86)']+'\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Auxiliary\\Build\\vcvarsamd64_x86.bat" >nul 2>&1 && set',shell=True,capture_output=True,text=True).stdout
for k in list(env):
    if k.upper()=='PATH': del env[k]
for k,v in [l.split('=',1) for l in t.split('\n') if '=' in l]: env['PATH' if k.upper()=='PATH' else k]=v
CL=shutil.which('cl',path=env['PATH'])
def one(a):
    i,f=a; o='%s/%04d.obj'%(D,i)
    p=subprocess.run([CL,'@build/cl.rsp',*(['/DSWG_OWN_STREAMS'] if f.endswith('ToolBugReporting.cpp') else []),'/c',*FL,'/Fo'+o,f],capture_output=True,env=env,creationflags=0x4000)
    return p.returncode,f,p.stdout.decode('latin-1')
bad=0
with ThreadPoolExecutor(20) as X, open(D+'/log.txt','w',encoding='latin-1') as g:
    for rc,f,z in X.map(one,enumerate(u)):
        if rc: bad+=1; g.write(f+'\n'+'\n'.join(l for l in z.split('\n') if 'error' in l)[:600]+'\n')
print('units',len(u),'failed',bad)
