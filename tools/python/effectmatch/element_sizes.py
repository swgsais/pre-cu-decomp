# Compares the element sizes that an original and its rebuilt copy divide by.
#
#   python tools/python/effectmatch/element_sizes.py EXE DLL MAP PAIRS
#
# A container of elements whose size is no power of two divides by multiplying with a constant: size = 2^(32+shift) /
# constant. Two instances of one template differ only there, so a pair made by order or by name can be wrong and
# still have the same calls and the same shape. Prints the pairs for which both sides divide but by other sizes.
import re, sys
import capstone, pefile

exe, dll, mapfile, pairfile = sys.argv[1:5]
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)


def image(path):
    pe = pefile.PE(path, fast_load=True)
    return pe.OPTIONAL_HEADER.ImageBase, pe.get_memory_mapped_image()


def body(mem, rva, limit=3000):
    """instructions up to the padding behind the function"""
    out, far = [], rva
    for i in md.disasm(mem[rva:rva + limit], rva):
        if i.mnemonic == 'int3' or i.mnemonic == 'nop' and i.address > far:
            break
        out.append((i.address, i.mnemonic, i.op_str))
        if i.mnemonic[0] == 'j' and i.op_str.startswith('0x'):
            t = int(i.op_str, 16)
            if rva <= t < rva + limit:
                far = max(far, t)
        if (i.mnemonic.startswith('ret') or i.mnemonic == 'jmp') and i.address >= far:
            break
    return out


def sizes(code):
    found = set()
    for n, (_, op, args) in enumerate(code):
        m = re.fullmatch(r'mov e.., (0x[0-9a-f]{8})', args and op + ' ' + args) if op == 'mov' else None
        if not m:
            continue
        magic, mul, shift = int(m[1], 16), False, None
        for _, o, a in code[n + 1:n + 14]:
            if o in ('imul', 'mul') and ',' not in a:
                mul = True
            elif mul and o in ('sar', 'shr') and re.match(r'e.x', a):
                k = a.split(', ')
                shift = (int(k[1], 16) if len(k) > 1 else 1)
                if shift != 31:
                    break
                shift = 0
                break
        if mul and shift is not None and magic > 0x10000000:
            size = 2 ** (32 + shift) / magic
            if abs(size - round(size)) < 1e-4 and 2 < size < 4096:
                found.add(round(size))
    return found


b1, m1 = image(exe)
b2, m2 = image(dll)
at = {}
for line in open(mapfile, encoding='latin1'):
    m = re.match(r'\s*000[1-3]:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{8})\s', line)
    if m:
        at.setdefault(m[1], int(m[2], 16))
checked = 0
for line in open(pairfile):
    va, name = line.split()[:2]
    if name not in at:
        continue
    a = sizes(body(m1, int(va, 16) - b1))
    if not a:
        continue
    b = sizes(body(m2, at[name] - b2))
    checked += bool(b)
    if b and a != b:
        print(va, 'original', sorted(a), 'ours', sorted(b), 'apart' if not a & b else 'partly', name[:170])
print('both sides divide:', checked, file=sys.stderr)
