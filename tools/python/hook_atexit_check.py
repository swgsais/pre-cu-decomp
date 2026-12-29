#!/usr/bin/env python3
"""List functions registered with atexit that are matched with something other than an exit routine.

A function pushed for atexit takes no arguments: it destroys one static object. The compiler
often inlines the destructor there, so the body looks like the destructor of the class and a
matcher that compares bodies takes it for that. Our destructor would then run on whatever ecx
holds.

usage: hook_atexit_check.py <original.exe> [pairs.txt]
"""
import re, struct, sys

ATEXIT = 0x0131DE49


def main():
    d = open(sys.argv[1], 'rb').read()
    pairs = sys.argv[2] if len(sys.argv) > 2 else 'build/hooks/pairs.txt'
    pe = struct.unpack_from('<I', d, 60)[0]
    first = pe + 24 + struct.unpack_from('<H', d, pe + 20)[0]
    _, rva, size, offset = struct.unpack_from('<IIII', d, first + 8)      # .text is the first section
    text, base = d[offset:offset + size], 0x400000 + rva
    targets = set()
    for m in re.finditer(rb'\x68(....)\xe8(....)', text, re.S):           # push function; call atexit
        if (base + m.end() + struct.unpack('<i', m[2])[0]) & 0xFFFFFFFF == ATEXIT:
            targets.add(struct.unpack('<I', m[1])[0])
    matched = {int(l.split()[0], 16): l.split()[1] for l in open(pairs)}
    bad = [v for v in sorted(targets) if v in matched and not matched[v].startswith('??__F')]
    print('atexit functions', len(targets), 'matched', sum(v in matched for v in targets), 'wrong kind', len(bad))
    for v in bad:
        print('0x%08X %s' % (v, matched[v][:150]))


if __name__ == '__main__':
    main()
