# return_values.py PAIRS RESULT.tsv...
# difftest notes a different eax but does not count it, because void functions leave anything there. The symbol tells the
# return type, so this lists the functions whose returned value really differs: one byte for bool and char, two for short.
# Left out: void functions, destructors, float results and values that the C++ rules leave unset (empty classes).
import ctypes,re,sys
def und(n):
    b=ctypes.create_string_buffer(8192); ctypes.windll.dbghelp.UnDecorateSymbolName(n.encode(),b,8192,0); return b.value.decode()
P={l.split()[0][2:].upper():l.split()[1] for l in open(sys.argv[1])}
seen={}
for f in sys.argv[2:]:
    for l in open(f,encoding='latin1'):
        m=re.match(r'([0-9A-F]{8})\t.*?(seed \d+) eax ([0-9A-F]{8}) and ([0-9A-F]{8})',l)
        if m: seen.setdefault(m[1],[]).append((int(m[3],16),int(m[4],16),m[2],f))
for v,rows in sorted(seen.items()):
    s=P.get(v)
    if not s or s.startswith(('??1','??_D')): continue
    t='T *' if s.startswith(('??0','??_G','??_E')) else re.split(r'__(?:cdecl|thiscall|stdcall|fastcall)',re.sub(r'^((public|private|protected): )?((static|virtual) )?','',und(s)))[0].strip()
    if t in('void','float','double') or re.match('(class|struct) ',t) and not t.endswith(('*','&')): continue
    mask=0xff if re.fullmatch('(const )?(bool|char|signed char|unsigned char)( const)?',t) else 0xffff if re.fullmatch('(const )?(short|unsigned short|char16_t|wchar_t)( const)?',t) else 0xffffffff
    for a,b,seed,f in rows:
        if (a^b)&mask: print(v,t,'%08X %08X'%(a,b),seed,f,s[:150]); break
