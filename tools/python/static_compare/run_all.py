# every comparison that only reads the code, for one rebuilt DLL: TAG DLLBASE PAIRS [only name...] -> build/chk/TAG/<name>.txt
import sys,os,subprocess,shutil,time,threading
from concurrent.futures import ThreadPoolExecutor
TAG,DB,PAIRS=sys.argv[1:4]; ONLY=set(sys.argv[4:]); EXE=os.environ['SWG_EXE']; D='build/chk/'+TAG; os.makedirs(D,exist_ok=True)
A=[EXE,DB+'.dll',DB+'.map',PAIRS]; S='tools/python/static_compare/'; M='tools/python/effectmatch/'
env=dict(os.environ,PYTHONPATH=S)
# name, command, file it writes itself (or None), stage
J=[('float_globals',[S+'float_globals.py'],None,0),
 ('element_sizes',[M+'element_sizes.py']+A,None,1),('load_signs',[M+'load_signs.py']+A,None,1),('signed_compares',[M+'signed_compares.py']+A,None,1),('same_code_names',[M+'same_code_names.py',EXE,PAIRS],None,1),
 ('argument_use',[M+'argument_use.py',EXE,PAIRS],None,1),('this_use',[M+'this_use.py']+A,None,1),('cleanup_calls',[M+'cleanup_calls.py',EXE,PAIRS],None,1),('object_offsets',[M+'object_offsets.py']+A+[D+'/own.tsv'],None,1),
 ('table_stores',[M+'table_stores.py']+A,None,1),('table_stores_all',[M+'table_stores.py']+A+['all'],None,1),
 ('offset_filter',[S+'offset_filter.py']+A+[D+'/own.tsv','5'],None,2),('constants',[S+'constants.py']+A+['5'],None,2),('float_constants',[S+'float_constants.py']+A,None,2),
 ('int_constants',[S+'int_constants.py']+A,None,2),('int_constants_rev',[S+'int_constants.py']+A+['rev'],None,2),('field_bits',[S+'field_bits.py']+A+['1'],'field_bits',2),
 ('compared_fields',[S+'compared_fields.py']+A+['3'],'compared_fields',2),('texts',[S+'texts.py']+A+['3'],'texts',2),('exception_frames',[S+'exception_frames.py']+A+['3'],'exception_frames',2),
 ('memory_work',[S+'memory_work.py']+A+['5'],'memory_work',2),('compare_limits',[S+'compare_limits.py']+A+['0'],'compare_limits',2),('switch_cases',[S+'switch_cases.py']+A+['1'],'switch_cases',2),
 ('off_by_one',[S+'off_by_one.py']+A+['0'],'off_by_one',2),('null_checks',[S+'null_checks.py']+A,'null_checks',2),('return_use',[S+'return_use.py',EXE,PAIRS],None,2),('call_constants',[S+'call_constants.py']+A,None,2),
 ('integer_in_float',[S+'integer_in_float.py',EXE,PAIRS],None,2),('special_float',[S+'special_float.py']+A,None,2)]
def go(j):
    n,c,f,_=j; t=time.time(); p=subprocess.run([sys.executable]+c,env=env,stdin=subprocess.DEVNULL,capture_output=True,text=True,encoding='utf-8',errors='replace')
    o=D+'/%s.out'%n; open(o,'w',encoding='utf-8').write(p.stdout+('\nSTDERR '+p.stderr[-800:] if p.returncode else ''))
    src='build/%s.txt'%f if f else None
    if src and os.path.exists(src) and os.path.getmtime(src)>t: shutil.copy(src,D+'/%s.txt'%n); k=sum(1 for _ in open(src,encoding='utf-8',errors='replace'))
    else: k=p.stdout.count('\n')
    print('%-18s %4ds exit %d lines %d'%(n,time.time()-t,p.returncode,k),flush=True)
for s in (0,1,2):
    with ThreadPoolExecutor(3) as ex: list(ex.map(go,[j for j in J if j[3]==s and (not ONLY or j[0] in ONLY)]))
