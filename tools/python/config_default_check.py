#!/usr/bin/env python3
"""Compare ConfigFile keys and default values: original decompile against our source.

usage: config_default_check.py <decompiled dir> <exe> <src dir> <out.tsv>

Original side: ConfigFile::getKey<Type>(section, key, default) calls in the decompiler output.
String names there are cut short, so the text is read from the executable at the address the
name ends in.  Our side: KEY_BOOL/KEY_INT/KEY_FLOAT/KEY_STRING macros and direct getKey calls.
Rows: verdict, section.key, original default, our default, original function, our file:line
"""
import os, re, struct, sys

dec, exe, src, out = sys.argv[1:5]
raw = open(exe, 'rb').read()
pe = struct.unpack_from('<I', raw, 0x3c)[0]
nsec = struct.unpack_from('<H', raw, pe + 6)[0]
opt = struct.unpack_from('<H', raw, pe + 20)[0]
secs = [struct.unpack_from('<4I', raw, pe + 24 + opt + 40 * i + 8) for i in range(nsec)]


def text(va):
    rva = va - 0x400000
    for vs, r, rs, ro in secs:
        if r <= rva < r + rs:
            o = ro + rva - r
            return raw[o:raw.index(b'\0', o)].decode('latin-1')
    return None


def args(s, i):
    """split the argument list that starts after the '(' at i"""
    depth, cur, res, q = 1, '', [], None
    while i < len(s):
        c = s[i]
        if q:
            cur += c
            if c == '\\':
                i += 1
                cur += s[i]
            elif c == q:
                q = None
        elif c in '"\'':
            q = c
            cur += c
        elif c == '(':
            depth += 1
            cur += c
        elif c == ')':
            depth -= 1
            if not depth:
                return [a.strip() for a in res + [cur]]
            cur += c
        elif c == ',' and depth == 1:
            res.append(cur)
            cur = ''
        else:
            cur += c
        i += 1
    return []


def ostr(a):
    m = re.search(r's_\w*_([0-9a-f]{8})$', a) or re.search(r'DAT_([0-9a-f]{8})$', a)
    if a.startswith('"'):
        return a[1:-1]
    return text(int(m.group(1), 16)) if m else None


def num(t, a):
    a = re.sub(r'\s+', '', a)
    try:
        if t == 'Bool':
            return {'true': '1', 'false': '0', '1': '1', '0': '0'}.get(a.lower(), '?' + a)
        if t == 'Int':
            v = eval(a, {}) if re.fullmatch(r"[-+*()0-9a-fA-Fx/]+", a) else None
            return '?' + a if v is None else str(int(v) & 0xffffffff)
        if t == 'Float':
            if re.fullmatch(r'0x[0-9a-f]+', a) or a == '0':
                return '%.6g' % struct.unpack('<f', struct.pack('<I', int(a, 16)))[0]
            b = re.sub(r'(?<=[0-9.])f', '', a)
            return '%.6g' % eval(b, {}) if re.fullmatch(r'[-+*/().0-9e]+', b) else '?' + a
    except Exception:
        pass
    return '?' + a


orig = {}
for d in sorted(os.listdir(dec)):
    p = os.path.join(dec, d)
    if not os.path.isdir(p):
        continue
    for f in os.listdir(p):
        s = open(os.path.join(p, f), encoding='latin-1').read()
        if 'ConfigFile::getKey' not in s:
            continue
        for m in re.finditer(r'ConfigFile::getKey(Bool|Int|Float|String)\s*\(', s):
            a = args(s, m.end())
            if len(a) < 3:
                continue
            sec, key = ostr(a[0]), ostr(a[1])
            if sec and key:
                v = a[-1]
                dflt = repr(ostr(v)) if m.group(1) == 'String' else num(m.group(1), v)
                orig.setdefault((sec, key), []).append((m.group(1), dflt, f[:-2]))

ours = {}
T = {'BOOL': 'Bool', 'INT': 'Int', 'FLOAT': 'Float', 'STRING': 'String'}
for root, _, fs in os.walk(src):
    if '3rd' in root:
        continue
    for f in fs:
        if not f.endswith(('.cpp', '.h')):
            continue
        p = os.path.join(root, f)
        s = open(p, encoding='latin-1').read()
        if 'KEY_' not in s and 'getKey' not in s:
            continue
        s = re.sub(r'/\*.*?\*/', lambda m: '\n' * m.group(0).count('\n'), s, flags=re.S)
        s = re.sub(r'(?m)//[^\n]*', '', s)
        macro = {}
        for m in re.finditer(r'#define\s+KEY_(BOOL|INT|FLOAT|STRING)\s*\(a,\s*b\)[^\n]*?getKey\w+\s*\(\s*"(\w+)"', s):
            macro[m.group(1)] = m.group(2)
        for m in re.finditer(r'(?m)^\s*KEY_(BOOL|INT|FLOAT|STRING)\s*\(', s):
            a = args(s, m.end())
            if m.group(1) in macro and len(a) >= 2:
                t = T[m.group(1)]
                v = repr(a[1][1:-1]) if t == 'String' and a[1].startswith('"') else num(t, a[1])
                ours.setdefault((macro[m.group(1)], a[0]), []).append((t, v, p, s.count('\n', 0, m.start(1)) + 1))
        for m in re.finditer(r'ConfigFile::getKey(Bool|Int|Float|String)\s*\(', s):
            a = args(s, m.end())
            if len(a) >= 3 and a[0].startswith('"') and a[1].startswith('"'):
                t, v = m.group(1), a[-1]
                v = repr(v[1:-1]) if t == 'String' and v.startswith('"') else num(t, v)
                ours.setdefault((a[0][1:-1], a[1][1:-1]), []).append((t, v, p, s.count('\n', 0, m.start()) + 1))

rows = []
for k in sorted(set(orig) | set(ours)):
    o, u = orig.get(k), ours.get(k)
    if not u:
        rows.append(('original only', k, o[0][1], '', o[0][2], ''))
        continue
    where = '%s:%d' % (u[0][2].replace('\\', '/'), u[0][3])
    if not o:
        rows.append(('ours only', k, '', u[0][1], '', where))
        continue
    ov, uv = {x[1] for x in o}, {x[1] for x in u}
    if ov & uv:
        verdict = 'same'
    elif any('?' in x for x in ov | uv):
        verdict = 'unclear'
    else:
        verdict = 'different'
    rows.append((verdict, k, '|'.join(sorted(ov)), '|'.join(sorted(uv)), o[0][2], where))
with open(out, 'w', newline='\n') as h:
    for v, k, a, b, c, d in rows:
        h.write('\t'.join((v, '.'.join(k), a, b, c, d)) + '\n')
n = {}
for r in rows:
    n[r[0]] = n.get(r[0], 0) + 1
print(n)
