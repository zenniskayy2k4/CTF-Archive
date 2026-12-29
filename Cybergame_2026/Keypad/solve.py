#!/usr/bin/env python3
"""
CTF Solver: Intergalactic - Keypad
Extracts passcode from intergalactic_keypad.exe by reimplementing
the validation logic found in the Ghidra decompilation.

Usage: python solve.py intergalactic_keypad.exe
"""

import struct
import sys

# ─────────────────────────────────────────────
#  PE Parser
# ─────────────────────────────────────────────

IMAGE_BASE = 0x140000000

def parse_pe(data):
    e_lfanew = struct.unpack_from('<I', data, 0x3c)[0]
    num_sections = struct.unpack_from('<H', data, e_lfanew + 6)[0]
    optional_hdr_size = struct.unpack_from('<H', data, e_lfanew + 20)[0]
    section_table_off = e_lfanew + 24 + optional_hdr_size
    sections = []
    for i in range(num_sections):
        s = section_table_off + i * 40
        vsize  = struct.unpack_from('<I', data, s + 8)[0]
        vaddr  = struct.unpack_from('<I', data, s + 12)[0]
        raw_size = struct.unpack_from('<I', data, s + 16)[0]
        raw_off  = struct.unpack_from('<I', data, s + 20)[0]
        sections.append((vaddr, vsize, raw_off, raw_size))
    return sections

def read_va(data, sections, va, size):
    rva = va - IMAGE_BASE
    for (vaddr, vsize, raw_off, raw_size) in sections:
        if vaddr <= rva < vaddr + vsize:
            off = raw_off + (rva - vaddr)
            return data[off:off + size]
    raise ValueError(f"VA 0x{va:x} not found in any section")

def extract_tables(data, sections):
    tables = {}
    # 21 × uint32 tables
    for name, va in [('A', 0x140026de0), ('B', 0x140026e40), ('C', 0x140026ea0)]:
        raw = read_va(data, sections, va, 21 * 4)
        tables[name] = list(struct.unpack_from('<21I', raw))
    # 21 × uint16 tables
    for name, va in [('D', 0x140026f00), ('E', 0x140026f40)]:
        raw = read_va(data, sections, va, 21 * 2)
        tables[name] = list(struct.unpack_from('<21H', raw))
    # S-box: 16 × uint32
    raw = read_va(data, sections, 0x1400231a0, 16 * 4)
    tables['sbox'] = list(struct.unpack_from('<16I', raw))
    return tables

# ─────────────────────────────────────────────
#  32-bit arithmetic primitives
#  (each maps to one of the obfuscated void wrappers)
# ─────────────────────────────────────────────

M = 0xFFFFFFFF

def rol32(x, n): n &= 0x1f; return ((x << n) | (x >> (32 - n))) & M
def ror32(x, n): n &= 0x1f; return ((x >> n) | (x << (32 - n))) & M
def add32(a, b): return (a + b) & M
def sub32(a, b): return (a - b) & M
def xor32(a, b): return a ^ b
def and32(a, b): return a & b
def or32(a, b):  return a | b
def mul32(a, b): return (a * b) & M

# ─────────────────────────────────────────────
#  Validation functions (reimplemented)
# ─────────────────────────────────────────────

def sbox_lookup(sbox, n):
    """FUN_140015450 — S-box indexed by low 4 bits of n"""
    # Note: FUN_140013550 is always False, so no branch taken
    idx = n & 0xf
    return sbox[idx]

def fn_140013480(sbox, i):
    """Position-only hash helper used in target3 computation"""
    uVar2 = sbox_lookup(sbox, i + 11)
    uVar3 = ror32(uVar2, (i + 9) & 0x1f)
    uVar2 = sbox_lookup(sbox, i + 2)
    uVar4 = rol32(uVar2, (i + 5) & 0x1f)
    uVar2 = (i + 1) & M
    uVar3 = xor32(uVar4, uVar3)
    uVar3 = add32(uVar3, mul32(uVar2, 0x45d9f3b))
    uVar4 = add32(sbox_lookup(sbox, i + 7), 0xd00dfeed)
    uVar3 = xor32(uVar3, uVar4)
    # 3-iteration loop (iVar5 = 1, 2, 3)
    for iVar5 in range(1, 4):
        uVar4 = sbox_lookup(sbox, uVar2)
        uVar3 = xor32(uVar3, uVar4)
        cVar1 = uVar2 & 0xff
        uVar2 = add32(uVar2, 1)
        uVar3 = rol32(uVar3, (cVar1 + 2) & 0x1f)
        uVar3 = add32(uVar3, xor32(mul32(iVar5, 0x1021), 0x9e3779b9))
    return uVar3 & 0xffffff

def fn_140013950(sbox, i):
    """Position-only hash helper used in target4 computation"""
    uVar1 = add32(sbox_lookup(sbox, i + 8), mul32(i + 3, 0x1b873593))
    uVar2 = rol32(sbox_lookup(sbox, i + 12), (i + 0x11) & 0x1f)
    return xor32(uVar1, uVar2) & 0xffff

def compute_target3(tables, i):
    """FUN_1400138e0 — expected 24-bit value for position i"""
    u1 = xor32(tables['A'][i], tables['B'][i])
    u1 = xor32(u1, rol32(tables['C'][i], (i + 9) & 0x1f))
    return (u1 ^ fn_140013480(tables['sbox'], i)) & 0xffffff

def compute_target4(tables, i):
    """FUN_1400140a0 — expected 16-bit value for position i"""
    u1 = xor32(tables['D'][i], tables['E'][i])
    return (u1 ^ fn_140013950(tables['sbox'], i)) & 0xffff

def hash_24bit(tables, i, d):
    """
    FUN_140013630 — 24-bit hash of (position, digit).
    Core of the per-digit check.
    """
    sbox = tables['sbox']
    uVar14 = 0x1021
    uVar13 = (i + 9) & M

    # Initial mixing
    uVar4 = add32(d, 0x30)
    uVar4 = xor32(uVar4, rol32(sbox_lookup(sbox, i + 1), i & 0x1f))
    uVar4 = add32(uVar4, sbox_lookup(sbox, i + 3))
    uVar4 = sub32(uVar4, or32(sbox_lookup(sbox, i + 5), 0x13579bdf))
    iVar12 = (d + 2) & M
    uVar4 = xor32(uVar4, mul32(i + 1, 0x9e3779b9))
    uVar5 = rol32(sbox_lookup(sbox, uVar13), (d + i + 7) & 0x1f)
    uVar11 = 0
    local_54 = add32(uVar4, uVar5)
    iVar1 = (i + 7) & M

    # 8-iteration mixing loop
    for _ in range(8):
        uVar4_val = (i + uVar11) & M
        uVar5    = sbox_lookup(sbox, uVar4_val)
        uVar6    = sbox_lookup(sbox, (uVar13 - 5) & M)
        uVar7    = sbox_lookup(sbox, uVar13)
        bVar2    = uVar11 & 0xff
        uVar11  += 1                              # increment BEFORE using as iVar10

        uVar8 = rol32(local_54, ((i ^ bVar2) + 3) & 0x1f)
        uVar8 = xor32(uVar8, uVar5)
        uVar9 = ror32(uVar6, (iVar12 - 1) & 0x1f)
        uVar8 = add32(uVar8, uVar9)

        iVar10 = add32(i, uVar11) & M             # uses NEW uVar11
        uVar8  = add32(uVar8, mul32(iVar10, uVar14))

        tmp      = xor32(mul32(uVar4_val, 0x1010101), 0xa5a5a5a5)
        uVar4_new = xor32(uVar8, add32(uVar7, tmp))
        # FUN_140013450 always True → always add AND(uVar5, uVar6)
        uVar4_new = add32(uVar4_new, and32(uVar5, uVar6))

        uVar13 = add32(uVar13, 1)
        uVar14 = add32(uVar14, 0x33)
        uVar4_new = ror32(uVar4_new, iVar1 & 0x1f)
        uVar5     = rol32(add32(uVar5, uVar7), iVar12 & 0x1f)
        uVar4_new = xor32(uVar4_new, uVar5)

        iVar10_3 = add32(iVar12, 3)
        iVar12   = add32(iVar12, 1)
        local_54 = add32(uVar4_new, mul32(iVar10_3, 0x1f123bb5))
        iVar1    = add32(iVar1, 5)

    # Finalisation
    # XNOR(0x6d2b79f5, 0xffffffff) = ~(~0x6d2b79f5) = 0x6d2b79f5
    r = xor32(local_54, 0x6d2b79f5)
    r = add32(r, rol32(sbox_lookup(sbox, i + 6),  11))   # ROL11
    r = sub32(r, ror32(sbox_lookup(sbox, i + 14), 13))   # ROR13
    return r & 0xffffff

def hash_16bit(tables, i, d, h24):
    """
    FUN_140013fa0 — 16-bit hash of (position, digit, h24).
    The result is XOR-ed with (h24 >> 7) & 0xffff before comparison —
    easy to miss when reading Ghidra output!
    """
    sbox = tables['sbox']
    uVar2 = add32(xor32(d, 0xa5), mul32(i + 7, 0x1021))
    uVar2 = xor32(uVar2, ror32(h24, (i + 3) & 0xf))
    acc   = add32(uVar2, sbox_lookup(sbox, i + 10))
    uVar2_cnt = (i + 1) & M

    for iVar6 in range(6):
        cVar1 = iVar6 & 0xff         # 0..5 (signed char, no sign issue here)
        u4 = add32(sbox_lookup(sbox, uVar2_cnt + 1),
                   sbox_lookup(sbox, uVar2_cnt + 6))
        u4  = rol32(u4, (cVar1 + d + 1) & 0x1f)
        acc = xor32(acc, u4)
        acc = add32(acc, mul32(iVar6 + 1, (i + 0x9e37) & M))
        acc = ror32(acc, uVar2_cnt & 0x1f)
        uVar2_cnt = add32(uVar2_cnt, 1)

    return acc & 0xffff

def check_digit(tables, i, d):
    """Return True if digit d is correct for position i"""
    target3 = compute_target3(tables, i)
    target4 = compute_target4(tables, i)
    v3      = hash_24bit(tables, i, d)
    v4_raw  = hash_16bit(tables, i, d, v3)
    v4      = xor32(v4_raw, (v3 >> 7) & 0xffff)   # ← crucial XOR
    return v3 == target3 and v4 == target4

def verify_final_hash(tables, passcode):
    """
    Replicate the rolling hash (FUN_140014270 accumulator)
    that must equal 0xf178ad4b after all 21 digits.
    """
    uVar8 = 0x9f3c4a11
    for i, ch in enumerate(passcode):
        d   = int(ch)
        v3  = hash_24bit(tables, i, d)
        v4r = hash_16bit(tables, i, d, v3)
        v4  = xor32(v4r, (v3 >> 7) & 0xffff)
        uVar7  = xor32(v3, mul32(i + 1, 0x1000193))
        uVar8  = rol32(uVar8, 5)
        uVar8  = add32(uVar8, uVar7)
        uVar7b = add32(v4, mul32(i + 3, 0x45d9f3b))
        uVar8  = xor32(uVar8, uVar7b)
    return uVar8

# ─────────────────────────────────────────────
#  Main solver
# ─────────────────────────────────────────────

def solve(exe_path):
    print(f"[*] Loading {exe_path}")
    with open(exe_path, 'rb') as f:
        data = f.read()

    print("[*] Parsing PE file...")
    sections = parse_pe(data)

    print("[*] Extracting data tables...")
    tables = extract_tables(data, sections)

    print("[*] Solving 21-digit passcode...\n")
    passcode = []
    for i in range(21):
        t3 = compute_target3(tables, i)
        t4 = compute_target4(tables, i)
        found = [d for d in range(10) if check_digit(tables, i, d)]
        if not found:
            print(f"Pos {i:2d}: NO SOLUTION  (target3=0x{t3:06x}, target4=0x{t4:04x})")
            sys.exit(1)
        d = found[0]
        passcode.append(str(d))
        print(f"Pos {i:2d}: {d}  (target3=0x{t3:06x}, target4=0x{t4:04x})")

    passcode_str = ''.join(passcode)

    print("\n[*] Verifying final hash...")
    final_hash = verify_final_hash(tables, passcode_str)
    expected   = 0xf178ad4b
    status     = "✓" if final_hash == expected else "✗ MISMATCH"
    print(f"    Hash: 0x{final_hash:08x}  (expected 0x{expected:08x})  {status}")

    if final_hash != expected:
        print("[!] Hash mismatch — implementation error")
        sys.exit(1)

    print()
    print("╔══════════════════════════════════════════╗")
    print(f"║  PASSCODE: {passcode_str:<29} ║")
    print("║  Use this to decrypt the .zip file       ║")
    print("╚══════════════════════════════════════════╝")
    return passcode_str

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print(f"Usage: python {sys.argv[0]} intergalactic_keypad.exe")
        sys.exit(1)
    solve(sys.argv[1])
