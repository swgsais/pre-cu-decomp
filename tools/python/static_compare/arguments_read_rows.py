# reads build/arguments_read.txt. python tools/python/static_compare/arguments_read_rows.py KIND
import sys,re
K=sys.argv[1]
for l in open('build/arguments_read.txt'):
    v,r=l.split(' ',1)
    if r.startswith('ARG'):
        m=re.match(r'ARG orig (\S*) \| ours ([0-9A-F,]*)( partly)? (\S+)',r); o,c,p,s=m[1],m[2],m[3] or '',m[4]
        k='both' if o and c else 'orig' if o else 'ours'
        if K==k: print(v,o or '-',c or '-',p,s[:110])
    elif r.startswith('RET') and K.startswith('ret'):
        m=re.match(r'RET orig (\S*) \| ours (\S*)( partly)? (\S+)',r)
        if m and ((K=='reto' and m[1]=='this') or (K=='retc' and m[1]!='this')): print(v,m[1],m[2],m[3] or '',m[4][:110])
