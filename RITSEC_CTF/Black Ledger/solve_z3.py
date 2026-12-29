import z3
import struct
import solve3

# Extract the constants from our solve3 imports
sbox4 = solve3.sbox4
local_e0 = solve3.local_e0
puVar38 = solve3.puVar38
puVar36 = solve3.puVar36
puVar32 = solve3.puVar32
rot_params = solve3.rot_params
dat_402740 = solve3.dat_402740
dat_4026e0 = solve3.dat_4026e0
XOR1 = solve3.XOR1
ADD1 = solve3.ADD1
XOR2 = solve3.XOR2
ADD2 = solve3.ADD2
uVar33 = solve3.uVar33
uVar43 = solve3.uVar43
local_c8 = solve3.local_c8
local_c4 = solve3.local_c4
local_90 = solve3.local_90
uStack_8c = solve3.uStack_8c
uStack_88 = solve3.uStack_88
local_84 = solve3.local_84

# Setup Z3 Solver
solver = z3.Solver()

# Z3 Array for SBox 4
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

# Input bytes 0-7
a0_0 = z3.BitVec('a0_0', 32)
a0_1 = z3.BitVec('a0_1', 32)

# Constraint them to be printable ASCII (optional but good)
for i in range(4):
    b = z3.Extract(i*8+7, i*8, a0_0)
    solver.add(b >= 0x20, b <= 0x7e)
    b2 = z3.Extract(i*8+7, i*8, a0_1)
    solver.add(b2 >= 0x20, b2 <= 0x7e)

# Initial setup
c0_lo = a0_0 ^ z3.BitVecVal(uVar33, 32) ^ z3.BitVecVal(XOR1, 32)
c0_hi = a0_1 + z3.BitVecVal(ADD1, 32) + z3.BitVecVal(uVar43, 32)

b8_lo = z3.BitVecVal(solve3.u32(local_c8 ^ uStack_8c ^ XOR2), 32)
b8_hi = z3.BitVecVal(solve3.u32(local_c4 + local_84 + ADD2), 32)

c0_regs = [c0_lo, c0_hi, b8_lo, b8_hi]

uVar37_flag = 7

# 12-iteration loop
for idx in range(12):
    uVar33_idx = idx
    uVar42 = idx & 3
    uVar30 = idx & 3
    uVar43_idx = uVar33_idx & 3
    next_idx = idx + 1
    
    e0_idx = next_idx & 7
    e0_val = struct.unpack_from('<I', local_e0, e0_idx * 4)[0]
    
    p38_off = ((idx + 2) & 3) * 4 + 0xe0
    p38_val = struct.unpack_from('<I', puVar38, p38_off)[0] if p38_off + 4 <= len(puVar38) else 0
    pv36_val = puVar36[uVar42]
    
    uVar33_new = z3.BitVecVal(e0_val ^ p38_val ^ pv36_val, 32) ^ c0_regs[uVar42]
    
    # Rotation
    uVar40 = (-int(uVar37_flag)) & 0x1f
    uVar33_new = z3_rol(uVar33_new, (32 - uVar40) & 0x1f)
    c0_regs[uVar42] = uVar33_new
    
    # Sbox sub
    p38_xor_off = uVar30 * 4 + 0xe0
    p38_xor_val = struct.unpack_from('<I', puVar38, p38_xor_off)[0] if p38_xor_off + 4 <= len(puVar38) else 0
    iVar23 = z3_sbox_sub(uVar33_new ^ z3.BitVecVal(p38_xor_val, 32))
    
    next_reg = (uVar43_idx + 1) & 3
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
    pv36_val = puVar36[i & 3]
    
    uVar43_f = (uVar41 ^ uVar43_f) + z3.BitVecVal(p32_val + pv36_val, 32)
    
    e0_off = ((i + 2) & 7) * 4
    e0_val = struct.unpack_from('<I', local_e0, e0_off)[0]
    uVar40_f = uVar31 ^ uVar40_f ^ z3.BitVecVal(e0_val, 32)

# XOR result
result = []
for i in range(16):
    result.append(flag_bytes[i] ^ z3.BitVecVal(dat_402740[i], 8))

for i in range(16, 27):
    result.append(flag_bytes[i] ^ z3.BitVecVal(dat_4026e0[i - 16], 8))

# Constraints on result (flag format: "RS{...}\0")
# We only care about 26 chars, the 27th is 0
solver.add(result[0] == ord('R'))
solver.add(result[1] == ord('S'))
solver.add(result[2] == ord('{'))
solver.add(result[25] == ord('}'))
# solver.add(result[26] == 0)

for i in range(26):
    solver.add(result[i] >= 0x20, result[i] <= 0x7e)

print("Solving...")
if solver.check() == z3.sat:
    m = solver.model()
    val_a0_0 = m.eval(a0_0).as_long()
    val_a0_1 = m.eval(a0_1).as_long()
    print(f"a0_0 = hex({val_a0_0}), a0_1 = hex({val_a0_1})")
    
    # decode the flag
    res_str = ""
    for i in range(26):
        res_str += chr(m.eval(result[i]).as_long())
    print(f"Flag: {res_str}")
    
    # Passphrase prefix
    p0 = struct.pack('<I', val_a0_0)
    p1 = struct.pack('<I', val_a0_1)
    print(f"Passphrase prefix: {p0 + p1}")
else:
    print("UNSAT")
