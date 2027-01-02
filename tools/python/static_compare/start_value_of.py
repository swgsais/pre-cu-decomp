# values of .bss float globals of the original after start-up:  python tools/python/static_compare/start_value_of.py HEXVA...
import sys,struct
m=open('build/glob.org','rb').read()
for a in sys.argv[1:]:
    o=int(a,16)-0x15DC000
    print(a,struct.unpack('<f',m[o:o+4])[0],hex(struct.unpack('<I',m[o:o+4])[0]))
