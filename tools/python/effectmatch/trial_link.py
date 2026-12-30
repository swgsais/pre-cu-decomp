# response files for a trial link next to the normal build
import pickle,os
MAX=int(os.environ.get('TRIAL_MAX','8'))     # the same limit as in trial_run.py: the linker drops what is not listed here
C=pickle.load(open('build/efloop.pkl','rb')); U=sorted({u for c,_ in C.values() if len(c)<=MAX for u in c})
os.makedirs('build/trial',exist_ok=True); d='build/recomp_stl/swgrecomp.dir/Release/'
libs='ws2_32 winmm user32 advapi32 shell32 ole32 version kernel32 gdi32 winspool oleaut32 uuid comdlg32'.split()
open('build/_trl.rsp','w',newline='\n').write('\n'.join(['/OUT:build\\trial\\swgrecomp.dll','/INCREMENTAL:NO','/NOLOGO','/FORCE','/MAP:build\\trial\\swgrecomp.map','/SUBSYSTEM:CONSOLE','/OPT:NOICF','/OPT:REF','/ENTRY:DllMain','/DYNAMICBASE','/NXCOMPAT','/MACHINE:X86','/SAFESEH:NO','/DLL','/IMPLIB:build\\trial\\swgrecomp.lib','build\\trial\\merged.lib']+[l+'.lib' for l in libs]+[d+'hook_main.obj',d+'external_symbols.obj','build/hooks/hooks_table.obj']+['"/INCLUDE:%s"'%u for u in U])+'\n')
print('include',len(U))
