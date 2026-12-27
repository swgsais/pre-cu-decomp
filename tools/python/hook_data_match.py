#!/usr/bin/env python3
"""Place variables by elimination (the last stage of hook_global_map.py; also a test on its own).

usage: hook_data_match.py <gm_state.pickle> <swgclient_recomp.lib> <lines.tsv>      prints the hide-and-place test

Every variable that is still unplaced gets the set of addresses it could have. An address is
possible when every paired function that uses the variable also uses the address in the original,
in the same way (see adduse() in hook_global_map.py), no placed variable owns it, and it lies
between the placed neighbours in declaration order (see hook_data_order.py). A variable is placed
  users     when two or more functions use it and one address is possible
  matching  when a function has as many unplaced variables as unplaced addresses and there is only
            one way to give each variable a possible address
  one       when one function uses it, one address is possible and no other variable could take it
When this ends, the rounds go on with a weaker demand on the use: the operand sizes overlap, or one
side moves the value as a float (the two compilers copy with different instructions). The rounds repeat, because every placed variable narrows the others.
"""
import collections, os, pickle, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hook_data_order as DO


def bounds(order, anch, n):
    if n not in order.grp: return None
    f, k, line = order.grp[n]
    r = anch.get((f, k), [])
    lo = max((x[1] for x in r if x[0] < line), default=None)
    hi = min((x[1] for x in r if x[0] > line), default=None)
    if lo is None and hi is None: return None
    if lo is None: lo = hi - 0x8000
    if hi is None: hi = lo + 0x8000
    return (lo, hi) if k != 'down' else (-hi, -lo)


def unique_matching(cand):
    """the one perfect matching of {variable: addresses}, or None when there is none or several"""
    names = sorted(cand, key=lambda n: len(cand[n]))
    own = {}

    def seat(n, seen, ban=None):
        for v in cand[n]:
            if v in seen or (n, v) == ban: continue
            seen.add(v)
            if v not in own or seat(own[v], seen, ban):
                own[v] = n
                return True
        return False
    for n in names:
        if not seat(n, set()): return None
    first = {n: v for v, n in own.items()}
    for n in names:                         # another matching must differ in some pair
        own.clear(); own.update({v: m for m, v in first.items() if m != n})
        if seat(n, set(), (n, first[n])): return None
    return first


def family(n):
    """the class of a variable; all vectors have one size, so a template counts without its arguments"""
    t = DO.vtype(n)
    m = re.match(r'[VU]\?\$(\w+)@', t)
    return m[1] if m else t


def families(order, anch):
    """class -> size, the usual distance between neighbours in declaration order"""
    got = collections.defaultdict(collections.Counter)
    for key, r in anch.items():
        for (l0, a0, n0), (l1, a1, n1) in zip(r, r[1:]):
            if order.at[n1] == order.at[n0] + 1:
                got[family(n1 if key[1] == 'down' else n0)][a1 - a0] += 1
    return {t: c.most_common(1)[0][0] for t, c in got.items() if c.most_common(1)[0][1] >= .5 * sum(c.values())}


def alike(a, b, loose):
    if a is None or b is None: return False
    return a == b or loose and bool(a[0] & b[0]) and (not a[1] or not b[1] or bool(a[1] & b[1]) or a[2] or b[2])


def run(order, pairs, lsig, osig, known, taken, bad, log=True):
    known, taken, new = dict(known), set(taken), {}
    users = collections.defaultdict(list)
    for va, name, O, U in pairs:
        for n, add in U:
            if n not in known: users[n].append((va, name, add, O))
    loose = False
    for rnd in range(40):
        anch = order.anchors(known)
        order.learn(anch); size = families(order, anch)
        inner = {v + k for n, v in known.items() if re.search(r'@@[0-3][VU]', n) for k in range(1, min(size.get(family(n), 0), 0x100))}
        cand = {}
        for n, us in users.items():
            if n in known: continue
            sets = []
            for va, name, add, O in us:
                s = lsig.get(name, {}).get((n, add))
                free = [v for v in O if v not in taken]
                if loose and not free: continue          # the original calls a function here that ours has inline
                here = {v - add for v in free if alike(s, osig.get((va, v)), loose)}
                if s and 16 in s[1]:                     # ours copies 16 bytes at once, the original word by word
                    here |= {v - add for v in free if all(4 in (osig.get((va, v + k)) or ((), ()))[1] for k in (0, 4, 8, 12))
                             and not 4 in (osig.get((va, v - 4)) or ((), ()))[1]}
                sets.append(here)
            c = set.intersection(*sets) if sets else set()
            if loose and not c and len(sets) >= 4:       # all users but one
                q = collections.Counter(v for x in sets for v in x)
                c = {v for v, k in q.items() if k >= len(sets) - 1}
            b = bounds(order, anch, n)
            if b: c = {v for v in c if b[0] < v < b[1]}
            c = {v for v in c if not bad(n, v, True) and v not in inner and not (DO.FIXED.get(DO.vtype(n)) == 4 and v % 4)}
            z = size.get(family(n), 0)
            if loose and len(c) > 1 and re.search(r'@@[0-3][VU]', n) and family(n) != 'basic_string' and max(c) - min(c) < z: c = {min(c)}     # members of one object: its start
            cand[n] = c
        got = collections.defaultdict(set)
        for n, c in cand.items():
            if len(c) == 1 and len({u[0] for u in users[n]}) > 1:
                got[n].add((next(iter(c)), 'only address all %d users share' % len(users[n])))
        want = collections.Counter(v for c in cand.values() for v in c)
        for n, c in cand.items():
            if len(c) == 1 and len({u[0] for u in users[n]}) == 1 and want[next(iter(c))] == 1 and n in order.grp and bounds(order, anch, n):
                got[n].add((next(iter(c)), 'one possible address, wanted by no other variable, used by 0x%08X' % users[n][0][0]))
        for va, name, O, U in pairs:
            us = {n for n, _ in U if n not in known}
            kn = {known[n] + a for n, a in U if n in known}
            os_ = [v for v in O if v not in taken and v not in kn]
            if not us or len(us) != len(os_) or len(us) > 40 or any(a for n, a in U if n in us): continue
            m = unique_matching({n: cand[n] & set(os_) for n in us})
            for n, v in (m or {}).items(): got[n].add((v, 'only way to match the variables of 0x%08X' % va))
        pick = {}
        for n, s in got.items():
            if len({v for v, _ in s}) == 1:
                v, how = sorted(s)[0]
                if not bad(n, v, len(users[n]) > 1): pick[n] = (v, how)
        d = collections.Counter(v for v, _ in pick.values())
        pick = {n: t for n, t in pick.items() if d[t[0]] == 1}
        if not pick:
            if loose: break
            loose = True; continue
        for n, t in pick.items():
            known[n] = t[0]; taken.add(t[0]); new[n] = (t[0], t[1] + (', used in another way' if loose else ''))
        if log: print('elimination round', rnd, 'new', len(pick))
    return new


def main():
    st = pickle.load(open(sys.argv[1], 'rb'))
    o = DO.Order(DO.groups(sys.argv[2], sys.argv[3]), st['pairs'], st['lsig'], st['osig'])
    known, taken = st['known'], st['taken']
    import random
    for seed in range(3):
        random.seed(seed)
        used = {n for _, _, _, U in st['pairs'] for n, _ in U}
        names = sorted(n for n in known if n in used)
        hide = set(random.sample(names, len(names) * 25 // 100))
        kn = {n: v for n, v in known.items() if n not in hide}
        new = run(o, st['pairs'], st['lsig'], st['osig'], kn, taken - {known[n] for n in hide}, lambda *a: None, False)
        res = collections.Counter(); wrong = []
        for n in hide:
            if n not in new: res['not placed', ''] += 1; continue
            how = new[n][1].split(' ')[1] + (' loose' if 'another way' in new[n][1] else '')
            res[how, 'right' if new[n][0] == known[n] else 'wrong'] += 1
            if new[n][0] != known[n]: wrong.append((n[:70], '%X' % known[n], '%X' % new[n][0], new[n][1]))
        print('hidden', len(hide)); [print('  ', q, k) for k, q in sorted(res.items())]
        for w in wrong[:8]: print('     ', *w)
    new = run(o, st['pairs'], st['lsig'], st['osig'], known, taken, lambda *a: None)
    print('new', len(new))
    pickle.dump(new, open('build/gmtmp/dm.pkl', 'wb'))


if __name__ == '__main__':
    main()
