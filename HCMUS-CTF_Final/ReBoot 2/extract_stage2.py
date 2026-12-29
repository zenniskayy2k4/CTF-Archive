from pathlib import Path
import struct
from collections import defaultdict

p = Path("kernel.elf").read_bytes()

RO_VA = 0xC07000
RO_OFF = 0x3000
VARBASE = 0x0800D008
GDT_BASE = 0x01800000

count = struct.unpack_from("<I", p, RO_OFF)[0]
off = RO_OFF + 0x20

mem = {}
for i in range(count):
    pg, idx, val = struct.unpack_from("<III", p, off + i * 12)
    mem[0x08000000 + pg * 0x1000 + idx * 4] = val & 0xffffffff

def bphys(pa):
    return (mem.get(pa & ~3, 0) >> ((pa & 3) * 8)) & 0xff

def dphys(pa):
    return sum(bphys(pa + i) << (8 * i) for i in range(4))

def xlate(cr3, la):
    pd = cr3 & 0xfffff000
    pde = dphys(pd + ((la >> 22) & 0x3ff) * 4)
    if not (pde & 1):
        raise Exception("no PDE")
    if pde & 0x80:
        return (pde & 0xffc00000) + (la & 0x3fffff)
    pt = pde & 0xfffff000
    pte = dphys(pt + ((la >> 12) & 0x3ff) * 4)
    if not (pte & 1):
        raise Exception("no PTE")
    return (pte & 0xfffff000) + (la & 0xfff)

def dlin(cr3, la):
    return dphys(xlate(cr3, la))

def ro_u16(va):
    return struct.unpack_from("<H", p, RO_OFF + (va - RO_VA))[0]

def ro_s16(va):
    return struct.unpack_from("<h", p, RO_OFF + (va - RO_VA))[0]

def desc_base(sel):
    addr = GDT_BASE + (sel & ~7)
    lo = dphys(addr)
    hi = dphys(addr + 4)
    return ((lo >> 16) & 0xffff) | ((hi & 0xff) << 16) | (hi & 0xff000000)

TSS_3FF8 = desc_base(0x3ff8)
TSS_CR3 = 0x1c
TSS_ESP = 0x38

# map physical variable page -> variable id
phys2var = {}
for idx in range(0x3000):
    voff = ro_s16(0x20D30A0 + idx * 2)
    if voff >= 0:
        phys2var[VARBASE + (voff << 12)] = idx

cr3s = sorted({a & ~0xfff for a in mem})

# prev_cr3 -> target_cr3, esp_const
prevs_by_target = defaultdict(list)
for cr3 in cr3s:
    try:
        target = dlin(cr3, TSS_3FF8 + TSS_CR3)
        esp = dlin(cr3, TSS_3FF8 + TSS_ESP)
        prevs_by_target[target].append((cr3, esp))
    except Exception:
        pass

assigns = defaultdict(list)

for cr3 in cr3s:
    try:
        dest = xlate(cr3, TSS_3FF8 + TSS_ESP)
    except Exception:
        continue

    if dest not in phys2var:
        continue

    var_id = phys2var[dest]

    # text char vars are 0x236..0x25d
    if not (0x236 <= var_id <= 0x25d):
        continue

    for prev, esp in prevs_by_target.get(cr3, []):
        val = (esp - 4) >> 2
        assigns[var_id].append((val, prev, cr3))

for start in [0x87ce000, 0x9c86000, 0xa24a000]:
    chars = ["?"] * 40

    for pos in range(40):
        var_id = 0x236 + pos
        for val, prev, cr3 in assigns[var_id]:
            # chọn các writer nằm gần block start
            if start <= cr3 <= start + 0x300000:
                if 32 <= val < 127:
                    chars[pos] = chr(val)
                    break

    print(hex(start), "".join(chars))