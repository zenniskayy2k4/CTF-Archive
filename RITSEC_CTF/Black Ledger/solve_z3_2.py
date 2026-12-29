import z3
import struct

# The constants we need (copied from the solve script)
fe = [0x481676f6, 0x82b84163, 0xded34c59, 0x260b2a76]
vm_out = [0x61f9b231, 0x1fae945f, 0x649a1e3c, 0xff3c2116]
vm_out2 = [0xd448b430, 0x704b0d9f, 0x720e45e0, 0xc65630cb]

local_f0, uStack_ec, uStack_e8, uStack_e4 = fe
uVar33 = local_f0
uVar43 = uStack_ec

a0_passphrase = b"zo21_parrot_lootutinyroutes1701!"
a0 = struct.unpack('<8I', a0_passphrase)
local_90 = a0[4] 
uStack_8c = a0[5]
uStack_88 = a0[6]
local_84 = a0[7] 

local_c8 = vm_out2[2]
local_c4 = vm_out2[3]

local_e0 = struct.pack('<8I', *vm_out, *vm_out2)

with open("dump.txt", 'r') as f:
    lines = f.readlines()

mem = {}
current_addr = None
import re
for line in lines:
    if "XREF" in line and not re.match(r'^\s*[0-9a-f]{8}', line, re.IGNORECASE):
        continue
    addr_match = re.match(r'^\s*([0-9a-f]{8})\s+(.*)', line, re.IGNORECASE)
    if addr_match:
        current_addr = int(addr_match.group(1), 16)
        rest = addr_match.group(2)
    else:
        if current_addr is None: continue
        rest = line.strip()
    bytes_match = re.match(r'^([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)(?:\s|$)', rest)
    if bytes_match:
        b_list = [int(x, 16) for x in bytes_match.group(1).split()]
        for b in b_list:
            mem[current_addr] = b
            current_addr += 1

def get_bytes(addr, size):
    return bytes([mem[addr + i] for i in range(size)])

sbox4 = list(get_bytes(0x004015d0, 256))
puVar38 = get_bytes(0x004025e0, 0x100)
puVar32 = get_bytes(0x004021e0, 0x500)
dat_402740 = get_bytes(0x00402740, 16)
dat_4026e0 = list(get_bytes(0x004026e0, 16))
rot_params = dat_4026e0

XOR1 = 0x5B36C144
ADD1 = 0x538A3AD4
XOR2 = 0xCAD5668F
ADD2 = 0x1B4770AF

puVar36 = [local_f0, uStack_ec, uStack_e8, uStack_e4]

b8_lo = (local_c8 ^ uStack_8c ^ XOR2) & 0xffffffff
b8_hi = (local_c4 + local_84 + ADD2) & 0xffffffff

solver = z3.Solver()

z3_sbox4 = z3.Array('sbox4', z3.BitVecSort(8), z3.BitVecSort(8))
for i in range(256):
    solver.add(z3.Select(z3_sbox4, z3.BitVecVal(i, 8)) == z3.BitVecVal(sbox4[i], 8))

def z3_sbox_sub(x):
    b0 = z3.Extract(7, 0, x)
    b1 = z3.Extract(15, 8, x)
    b2 = z3.Extract(23, 16, x)
    b3 = z3.Extract(31, 24, x)
    return z3.Concat(
        z3.Select(z3_sbox4, b3),
        z3.Select(z3_sbox4, b2),
        z3.Select(z3_sbox4, b1),
        z3.Select(z3_sbox4, b0)
    )

def z3_rol(x, n):
    if n == 0: return x
    return z3.RotateLeft(x, n)

a0_0 = z3.BitVec('a0_0', 32)
a0_1 = z3.BitVec('a0_1', 32)

# Constraint them to be printable ASCII
for i in range(4):
    b = z3.Extract(i*8+7, i*8, a0_0)
    solver.add(b >= 0x20, b <= 0x7e)
    b2 = z3.Extract(i*8+7, i*8, a0_1)
    solver.add(b2 >= 0x20, b2 <= 0x7e)

c0_lo = a0_0 ^ z3.BitVecVal(uVar33, 32) ^ z3.BitVecVal(XOR1, 32)
c0_hi = a0_1 + z3.BitVecVal(ADD1, 32) + z3.BitVecVal(uVar43, 32)

c0_regs = [c0_lo, c0_hi, z3.BitVecVal(b8_lo, 32), z3.BitVecVal(b8_hi, 32)]

uVar37_flag = 7

for idx in range(12):
    uVar42 = idx & 3
    uVar30 = idx & 3
    
    e0_idx = (idx + 1) & 7
    e0_val = struct.unpack_from('<I', local_e0, e0_idx * 4)[0]
    
    p38_off = ((idx + 2) & 3) * 4 + 0xe0
    p38_val = struct.unpack_from('<I', puVar38, p38_off)[0] if p38_off + 4 <= len(puVar38) else 0
    pv36_val = puVar36[uVar42]
    
    uVar33_new = z3.BitVecVal(e0_val ^ p38_val ^ pv36_val, 32) ^ c0_regs[uVar42]
    
    uVar40 = (-int(uVar37_flag)) & 0x1f
    uVar33_new = z3_rol(uVar33_new, (32 - uVar40) & 0x1f)
    c0_regs[uVar42] = uVar33_new
    
    p38_xor_off = uVar30 * 4 + 0xe0
    p38_xor_val = struct.unpack_from('<I', puVar38, p38_xor_off)[0] if p38_xor_off + 4 <= len(puVar38) else 0
    iVar23 = z3_sbox_sub(uVar33_new ^ z3.BitVecVal(p38_xor_val, 32))
    
    next_reg = ((idx & 3) + 1) & 3
    c0_regs[next_reg] = c0_regs[next_reg] + iVar23
    
    if idx < len(rot_params):
        uVar37_flag = rot_params[idx]

uVar43_f = c0_regs[0]
uVar40_f = c0_regs[1]
uVar33_f = c0_regs[2]
uVar34_f = c0_regs[3]

flag_bytes = []

for i in range(27):
    iVar23 = uVar43_f + uVar34_f
    b = z3.Extract(23, 16, iVar23) ^ z3.Extract(15, 8, iVar23) ^ z3.Extract(7, 0, iVar23) ^ z3.Extract(31, 24, iVar23)
    flag_bytes.append(b)
    
    uVar41 = uVar34_f ^ uVar40_f
    uVar31 = uVar43_f ^ uVar33_f
    uVar33_f = uVar31 ^ (uVar40_f << 9)
    uVar34_f = z3_rol(uVar41, 11)
    
    p32_off = (i & 3) * 4 + 0x4e0
    p32_val = struct.unpack_from('<I', puVar32, p32_off)[0]
    
    uVar43_f = (uVar41 ^ uVar43_f) + z3.BitVecVal(p32_val + puVar36[i & 3], 32)
    
    e0_off = ((i + 2) & 7) * 4
    e0_val = struct.unpack_from('<I', local_e0, e0_off)[0]
    uVar40_f = uVar31 ^ uVar40_f ^ z3.BitVecVal(e0_val, 32)

result = []
for i in range(16):
    result.append(flag_bytes[i] ^ z3.BitVecVal(dat_402740[i], 8))

for i in range(16, 27):
    result.append(flag_bytes[i] ^ z3.BitVecVal(dat_4026e0[i - 16], 8))

solver.add(result[0] == ord('R'))
solver.add(result[1] == ord('I'))
solver.add(result[2] == ord('T'))
solver.add(result[3] == ord('S'))
solver.add(result[4] == ord('E'))
solver.add(result[5] == ord('C'))
solver.add(result[6] == ord('{'))
solver.add(result[25] == ord('}'))

for i in range(7, 25):
    solver.add(result[i] >= 0x20, result[i] <= 0x7e)

print("[*] Z3 Model Constructed, solving...")
if solver.check() == z3.sat:
    m = solver.model()
    val_a0_0 = m.eval(a0_0).as_long()
    val_a0_1 = m.eval(a0_1).as_long()
    print(f"a0_0 = hex({val_a0_0}), a0_1 = hex({val_a0_1})")
    
    p0 = struct.pack('<I', val_a0_0)
    p1 = struct.pack('<I', val_a0_1)
    print(f"Passphrase prefix: {p0 + p1}")
    
    flag_str = ""
    for i in range(26):
        flag_str += chr(m.eval(result[i]).as_long())
    print(f"\n[+] FLAG: {flag_str}")
else:
    print("[-] UNSAT")
