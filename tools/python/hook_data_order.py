#!/usr/bin/env python3
"""Place variables by declaration order (a stage of hook_global_map.py; also a test on its own).

usage: hook_data_order.py <gm_state.pickle> <swgclient_recomp.lib> <lines.tsv>      prints the leave-one-out test
The state file is what hook_global_map.py writes when GM_STATE_DUMP names one.

Observed in the original (2026-12-27, 2,700 neighbouring pairs of variables placed by other
evidence): MSVC 7.1 lays out the variables of one .cpp file in declaration order, in groups.
  up    a plain number, bool or pointer with a constant initialiser: addresses rise (554 of 564).
        Non-zero ones are in the initialised part of .data, zero ones in the zero-filled part.
  down  everything else, i.e. no initialiser, or an object with a constructor: addresses fall
        (2,081 of 2,141)
So the placed neighbours of a variable bound its address. Inside those bounds the variable is
placed when exactly one free address is used by the originals of all functions that use it.
The variables of a group are also packed, so walking from a placed one over the sizes gives the
address of the next. Sizes are learned per type from neighbours that are both placed. A walked
address counts when the walk from the other side agrees or when the originals of all users use it.
"""
import bisect, collections, os, pickle, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_safety as H

REACH = 0x400      # how far past the last placed neighbour an address may lie


def longnames(lib):
    raw = open(lib, 'rb').read()
    o = 8
    while o < len(raw):
        n = raw[o:o + 16].decode('latin1').strip()
        z = int(raw[o + 48:o + 58])
        if n == '//':
            return raw[o + 60:o + 60 + z]
        if n not in ('/', ''):
            return b''
        o += 60 + z + (z & 1)
    return b''


def groups(lib, lines):
    """symbol -> (source file, 'data' | 'zero' | 'down', line)"""
    src = {}
    for l in open(lines, encoding='utf-8', errors='replace'):
        c = l.rstrip('\n').split('\t')
        if c[1].endswith('.cpp'):
            src.setdefault(c[0], c[1])
    out, text = {}, {}
    for name, body in H.members(lib):
        p = H.parse_obj(body)
        if not p:
            continue
        secs, syms = p
        files = collections.Counter(src[s[0]] for s in syms if s and s[2] > 0 and s[0] in src)
        if not files:
            continue
        f = files.most_common(1)[0][0]
        if f not in text:
            try:
                text[f] = open(f, encoding='latin1').read().split('\n')
            except OSError:
                text[f] = []
        want = {}
        for s in syms:
            if not s or s[2] <= 0 or s[4] not in (2, 3) or not s[0].startswith('?') or s[0].startswith('??'):
                continue
            flags = secs[s[2] - 1][1]
            m = re.match(r'\?([A-Za-z_]\w*)@', s[0])
            if m and not flags & 0x20 and flags & 0x80000000 and not re.search(r'@4', s[0]):
                want.setdefault(m[1], []).append((s[0], bool(flags & 0x80)))
        if not want:
            continue
        for i, x in enumerate(text[f], 1):
            x = x.split('//')[0]
            if re.match(r'\s*(return|extern|delete|typedef|else|using|case|goto)\b', x):
                continue
            m = re.match(r'^\s{0,8}[A-Za-z_][\w:<>,\s\*&]*?[\s\*&>:](\w+)\s*((\[[^\]]*\]\s*)*)(;|=|\(|\{)', x)
            if not m or m[1] not in want:
                continue
            v = want.pop(m[1])
            if len(v) > 1:
                continue             # one name in two namespaces of the file
            s, bss = v[0]
            plain = not re.search(r'@@[0-3][VU]', s) and s.endswith('A')
            out.setdefault(s, (f, ('zero' if bss else 'data') if plain and m[4] == '=' else 'down', i))
    return out


def longest(rows):
    """the longest run of rows (line, address) whose addresses rise: drops wrong anchors"""
    tails, back, idx = [], [], []
    for i, (_, a, _) in enumerate(rows):
        k = bisect.bisect_left(tails, a)
        if k == len(tails):
            tails.append(a); idx.append(i)
        else:
            tails[k] = a; idx[k] = i
        back.append(idx[k - 1] if k else -1)
    out, i = [], idx[-1] if idx else -1
    while i >= 0:
        out.append(rows[i]); i = back[i]
    return out[::-1]


FIXED = {'M': 4, 'H': 4, 'I': 4, 'J': 4, 'K': 4, '_N': 1, 'N': 8}


def vtype(n):
    """the type part of a decorated variable name"""
    m = re.search(r'@@[0-3](.*)[AB]$', n)
    return re.sub(r'\?A0x[0-9a-f]+', '?A', m[1]) if m else n


class Order:
    def __init__(self, grp, pairs, lsig, osig):
        self.grp = grp
        self.users = collections.defaultdict(list)
        for va, name, O, U in pairs:
            for n, add in U:
                if n in grp:
                    self.users[n].append((va, name, add, set(O)))
        self.lsig, self.osig = lsig, osig
        self.rows = collections.defaultdict(list)
        for n, (f, k, l) in grp.items():
            self.rows[f, k].append((l, n))
        self.at = {}
        for r in self.rows.values():
            r.sort()
            for i, (_, n) in enumerate(r):
                self.at[n] = i

    def learn(self, anch):
        """type -> size, from neighbours in declaration order that are both placed"""
        got = collections.defaultdict(collections.Counter)
        for key, r in anch.items():
            for (l0, a0, n0), (l1, a1, n1) in zip(r, r[1:]):
                if self.at[n1] == self.at[n0] + 1:
                    got[vtype(n1 if key[1] == 'down' else n0)][a1 - a0] += 1
        self.size = {}
        for t, c in got.items():
            c = collections.Counter({z: q for z, q in c.items() if z < 0x2000})
            if not c: continue
            z, q = c.most_common(1)[0]
            if q >= 0.6 * sum(c.values()) and (q > 1 or t not in FIXED):
                self.size[t] = z
        self.size.update(FIXED)

    def step(self, a, n0, n1, k, back=False):
        """address of the neighbour of a variable at a; n0 is declared before n1"""
        z = self.size.get(vtype(n1 if k == 'down' else n0))
        if z is None: return None
        if k == 'down':                 # n1 lies below n0
            if not back:
                v = a - z; al = min(4, z) if z in (1, 2) else 4
                return v - v % al
            return a + z if z % 4 == 0 else None
        z1 = self.size.get(vtype(n1 if not back else n0))
        if z1 is None: return None
        if not back:
            v = a + z; al = z1 if z1 in (1, 2) else 4
            return v + -v % al
        return a - z if z % 4 == 0 else None

    def walk(self, n, known, skip=None):
        """(address from the nearest placed one declared before, from the one after)"""
        f, k, _ = self.grp[n]
        r, i, out = self.rows[f, k], self.at[n], []
        for d in (-1, 1):
            j = i + d
            while 0 <= j < len(r) and abs(j - i) <= 40 and (r[j][1] not in known or r[j][1] == skip): j += d
            v = known.get(r[j][1]) if 0 <= j < len(r) and abs(j - i) <= 40 else None
            while v is not None and j != i:
                m = j - d
                v = self.step(v, r[j][1], r[m][1], k) if d < 0 else self.step(v, r[m][1], r[j][1], k, True)
                j = m
            out.append(v)
        return out

    def anchors(self, known, skip=None):
        g = collections.defaultdict(list)
        for n, v in known.items():
            if n in self.grp and n != skip:
                f, k, l = self.grp[n]
                g[f, k].append((l, v if k != 'down' else -v, n))
        return {k: longest(sorted(r)) for k, r in g.items()}

    def place(self, n, anch, taken, skip=None, loose=False):
        f, k, line = self.grp[n]
        us = self.users.get(n)
        if not us:
            return None
        r = anch.get((f, k), [])
        if skip:
            r = [x for x in r if x[2] != skip]
        lo = max((x[1] for x in r if x[0] < line), default=None)
        hi = min((x[1] for x in r if x[0] > line), default=None)
        if lo is None and hi is None:
            return None
        both = lo is not None and hi is not None
        if lo is None: lo = hi - REACH
        if hi is None: hi = lo + REACH
        sgn = 1 if k != 'down' else -1
        c = collections.Counter()
        for va, name, add, O in us:
            for v in {x - add for x in O}:
                if lo < sgn * v < hi and v not in taken and (loose or self.lsig.get(name, {}).get((n, add)) == self.osig.get((va, v + add))):
                    c[v] += 1
        full = [v for v, q in c.items() if q >= len(us) - (len(us) >= 5)]
        if len(full) != 1 or (len(us) == 1 and len(c) > 1):
            return None
        if loose and not both:
            return None
        return full[0], 'between two placed neighbours, other use' if loose else 'between two placed neighbours' if both else 'next to a placed neighbour', len(us), sum(1 for x in us if (full[0] + x[2]) in x[3])


    def pack(self, n, known, anch, taken, skip=None):
        f, k, line = self.grp[n]
        a, b = self.walk(n, known, skip)
        us = self.users.get(n, [])
        r = [x for x in anch.get((f, k), []) if x[2] != skip]
        sgn = 1 if k != 'down' else -1
        lo = max((x[1] for x in r if x[0] < line), default=None)
        hi = min((x[1] for x in r if x[0] > line), default=None)
        def used(v): return sum(1 for x in us if v + x[2] in x[3])
        for v, how in ((a, 'packed on both sides') if a == b else (None, ''), (a, 'packed after its neighbour'), (b, 'packed before its neighbour')):
            if v is None or v in taken or lo is not None and sgn * v <= lo or hi is not None and sgn * v >= hi: continue
            q = used(v)
            if how == 'packed on both sides' and (not us or q) or us and q == len(us):
                return v, how, len(us), q
        return None


def run(order, known, taken, bad):
    known, taken, new = dict(known), set(taken), {}
    for rnd in range(30):
        anch, got = order.anchors(known), {}
        order.learn(anch)
        good = {x[2]: known[x[2]] for r in anch.values() for x in r}
        for n in order.grp:
            if n in known:
                continue
            r = order.place(n, anch, taken) or order.pack(n, good, anch, taken) or order.place(n, anch, taken, loose=True)
            if r and not bad(n, r[0], r[2] > 1):
                got[n] = r
        rows, got = got, {}
        for how in (('packed on both sides',), ('between two placed neighbours',), None):    # the surest first
            pick = {n: r for n, r in rows.items() if how is None or r[1] in how}
            d = collections.Counter(r[0] for r in pick.values())
            got = {n: r for n, r in pick.items() if d[r[0]] == 1}
            if got:
                break
        if not got:
            break
        for n, r in got.items():
            known[n] = r[0]; taken.add(r[0])
            new[n] = (r[0], 'declaration order: %s, used by the originals of %d of %d users' % (r[1], r[3], r[2]))
        print('declaration order round', rnd, 'new', len(got))
    return new


def main():
    st = pickle.load(open(sys.argv[1], 'rb'))
    grp = groups(sys.argv[2], sys.argv[3])
    o = Order(grp, st['pairs'], st['lsig'], st['osig'])
    known, taken = st['known'], st['taken']
    print('variables with a declaration', len(grp), dict(collections.Counter(g[1] for g in grp.values())), 'placed', sum(1 for n in grp if n in known))
    import random
    for seed in range(3):                # hide a third of the placed variables and place them again
        random.seed(seed)
        names = sorted(n for n in known if n in grp)
        hide = set(random.sample(names, len(names) * 35 // 100))
        kn = {n: v for n, v in known.items() if n not in hide}
        new = run(o, kn, taken - {known[n] for n in hide}, lambda *a: None)
        res = collections.Counter(); wrong = []
        for n in hide:
            if n not in new: res['not placed', ''] += 1; continue
            how = new[n][1].split(': ')[1].split(', used by')[0]
            res[how, 'right' if new[n][0] == known[n] else 'wrong'] += 1
            if new[n][0] != known[n]: wrong.append((n[:70], '%X' % known[n], '%X' % new[n][0], new[n][1][19:]))
        print('hidden', len(hide)); [print('  ', q, k) for k, q in sorted(res.items())]
        for w in wrong[:12]: print('     ', *w)
    print('new', len(run(o, known, taken, lambda *a: None)))


if __name__ == '__main__':
    main()
