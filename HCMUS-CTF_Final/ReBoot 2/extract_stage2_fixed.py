from pathlib import Path
import struct

p = Path('kernel.elf').read_bytes()
RO_OFF = 0x3000
VARBASE = 0x0800D008
GDT_BASE = 0x01800000
IDT_BASE = 0x00400000

TSS_OFF = {
    'prev':0x00,'cr3':0x1c,'eip':0x20,'eflags':0x24,'eax':0x28,'ecx':0x2c,
    'edx':0x30,'ebx':0x34,'esp':0x38,'ebp':0x3c,'esi':0x40,'edi':0x44,
    'es':0x48,'cs':0x4c,'ss':0x50,'ds':0x54,'fs':0x58,'gs':0x5c,'ldt':0x60,
}
SAVE_FIELDS = ['eip','eflags','eax','ecx','edx','ebx','esp','ebp','esi','edi','es','cs','ss','ds','fs','gs','ldt']
LOAD_FIELDS = ['cr3','eip','eflags','eax','ecx','edx','ebx','esp','ebp','esi','edi','es','cs','ss','ds','fs','gs','ldt']

cnt = struct.unpack_from('<I', p, RO_OFF)[0]
mem = {}
for i in range(cnt):
    pg, idx, val = struct.unpack_from('<III', p, RO_OFF + 0x20 + i * 12)
    mem[0x08000000 + pg * 0x1000 + idx * 4] = val & 0xffffffff

# Important: boot code creates selector 0x18 descriptor and copies GDT to 0x01800000.
base = 0xC01020
mem[0x08004018] = ((base & 0xffff) << 16) | 0x67
mem[0x0800401c] = (base & 0xff000000) | ((base >> 16) & 0xff) | 0x408900
for a in range(0, 0x4000, 4):
    mem[0x01800000 + a] = mem.get(0x08004000 + a, 0)

class PF(Exception):
    pass

def bphys(pa):
    return (mem.get(pa & ~3, 0) >> ((pa & 3) * 8)) & 0xff

def dphys(pa):
    return sum(bphys(pa + i) << (8 * i) for i in range(4))

def xlate(cr3, la, write=False):
    cr3 &= 0xfffff000
    la &= 0xffffffff
    if cr3 == 0x07c00000:
        return la
    pde = dphys(cr3 + ((la >> 22) & 0x3ff) * 4)
    if not (pde & 1):
        raise PF(hex(la))
    if pde & 0x80:
        if write and not (pde & 2):
            raise PF(hex(la))
        return (pde & 0xffc00000) + (la & 0x3fffff)
    pte = dphys((pde & 0xfffff000) + ((la >> 12) & 0x3ff) * 4)
    if not (pte & 1):
        raise PF(hex(la))
    if write and not (pte & 2):
        raise PF(hex(la))
    return (pte & 0xfffff000) + (la & 0xfff)

def dlin(cr3, la):
    return dphys(xlate(cr3, la, False))

def desc(cr3, sel):
    a = GDT_BASE + (sel & ~7)
    lo, hi = dlin(cr3, a), dlin(cr3, a + 4)
    base = ((lo >> 16) & 0xffff) | ((hi & 0xff) << 16) | (hi & 0xff000000)
    return {'base': base & 0xffffffff, 'type': (hi >> 8) & 0xf, 's': (hi >> 12) & 1, 'p': (hi >> 15) & 1}

def gate(cr3, vec):
    a = IDT_BASE + vec * 8
    lo, hi = dlin(cr3, a), dlin(cr3, a + 4)
    return {'sel': (lo >> 16) & 0xffff, 'type': (hi >> 8) & 0x1f, 'p': (hi >> 15) & 1}

def ro_s16(va):
    return struct.unpack_from('<h', p, RO_OFF + (va - 0xc07000))[0]

# Physical page -> variable ids. There are aliases, so do NOT overwrite blindly.
phys2ids = {}
for i in range(0x5000):
    try:
        off = ro_s16(0x20D30A0 + i * 2)
    except Exception:
        break
    if off >= 0:
        phys2ids.setdefault(VARBASE + (off << 12), []).append(i)

def choose_var(pa):
    ids = phys2ids.get(pa, [])
    # Prefer visible text char vars.
    for lo, hi in [(0x236, 0x25d), (0x20e, 0x235), (0x25e, 0x285), (0x20c, 0x20d), (0, 0x5000)]:
        good = [x for x in ids if lo <= x <= hi]
        if good:
            return good[0]
    return None

base_3ff8 = desc(0x07c00000, 0x3ff8)['base']

def one_transition(sel, cr3, vec):
    g = gate(cr3, vec)
    if not g['p'] or g['type'] != 5:
        raise RuntimeError('bad task gate')
    ns = g['sel']
    nd = desc(cr3, ns)
    if not nd['p'] or nd['s'] or nd['type'] not in (9, 11):
        raise RuntimeError('bad TSS descriptor')

    curbase = desc(cr3, sel)['base']
    for f in SAVE_FIELDS:
        xlate(cr3, curbase + TSS_OFF[f], True)

    newbase = nd['base']
    xlate(cr3, newbase + TSS_OFF['prev'], True)
    vals = {f: dlin(cr3, newbase + TSS_OFF[f]) for f in LOAD_FIELDS}
    vals['esp_after_push'] = (vals['esp'] - 4) & 0xffffffff
    xlate(vals['cr3'], vals['esp_after_push'], True)
    return ns, vals['cr3'], vals

def transition(sel, cr3):
    vec = 14
    for _ in range(30):
        try:
            return one_transition(sel, cr3, vec)
        except PF:
            vec = 8
    raise RuntimeError('delivery loop')

def extract(start_cr3, steps=120):
    sel, cr3 = 0x1ff8, start_cr3
    chars = ['?'] * 40
    for _ in range(steps):
        try:
            ns, ncr3, vals = transition(sel, cr3)
        except Exception:
            break
        if ns == 0x3ff8:
            try:
                dest = xlate(ncr3, base_3ff8 + TSS_OFF['esp'], True)
                var = choose_var(dest)
                val = vals['esp_after_push'] >> 2
                if var is not None and 0x236 <= var <= 0x25d and 32 <= val < 127:
                    chars[var - 0x236] = chr(val)
            except Exception:
                pass
        sel, cr3 = ns, ncr3
    return ''.join(chars)

for start in [0x87c6000, 0x9c7e000, 0xa242000]:
    print(hex(start), repr(extract(start)))
