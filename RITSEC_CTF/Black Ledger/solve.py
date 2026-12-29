import struct, sys

# ─── helpers ───
M32 = 0xFFFFFFFF
def u32(x): return x & M32
def ROL(x, n):
    n &= 0x1f
    if n == 0: return x
    return u32((x << n) | (x >> (32 - n)))
def ROR(x, n): return ROL(x, 32 - (n & 0x1f))
def modinv(a, m): return pow(a, -1, m)

# ─── read binary directly ───
import os
_dir = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_dir, 'black_ledger'), 'rb') as f:
    elf = f.read()

# ELF: find offset of virtual address in file
# Simple approach: parse program headers
e_phoff = struct.unpack_from('<Q', elf, 0x20)[0]
e_phentsize = struct.unpack_from('<H', elf, 0x36)[0]
e_phnum = struct.unpack_from('<H', elf, 0x38)[0]

segments = []
for i in range(e_phnum):
    off = e_phoff + i * e_phentsize
    p_type, p_flags = struct.unpack_from('<II', elf, off)
    p_offset, p_vaddr, p_paddr, p_filesz, p_memsz = struct.unpack_from('<QQQQQ', elf, off + 8)
    segments.append((p_vaddr, p_filesz, p_offset))

def read_mem(vaddr, size):
    result = bytearray(size)
    for i in range(size):
        va = vaddr + i
        for seg_va, seg_fsz, seg_off in segments:
            if seg_va <= va < seg_va + seg_fsz:
                result[i] = elf[seg_off + (va - seg_va)]
                break
    return bytes(result)

# ─── S-boxes ───
sbox1 = list(read_mem(0x004010e0, 256))
sbox2 = list(read_mem(0x004011e0, 256))
sbox3 = list(read_mem(0x004014d0, 256))
sbox4 = list(read_mem(0x004015d0, 256))

inv_sbox3 = [0]*256
inv_sbox4 = [0]*256
for i in range(256):
    inv_sbox3[sbox3[i]] = i
    inv_sbox4[sbox4[i]] = i

# ─── key data ───
switch_tbl = list(read_mem(0x004010d0, 11))  # switchdataD_004010d0
feistel_keys_raw = read_mem(0x004013c0, 160)
feistel_K = struct.unpack('<40I', feistel_keys_raw)
feistel_params = list(read_mem(0x00401460, 100))

# VM instruction data
vm_data = read_mem(0x004016d0, 0xfc8)

# NEON shift constants for VM stream cipher
dat_4026f0 = struct.unpack('<q', read_mem(0x004026f0, 8))[0]  # shift amounts
dat_4026f8 = struct.unpack('<q', read_mem(0x004026f8, 8))[0]
# XOR mask for stream cipher
dat_402700 = read_mem(0x00402700, 8)  # 0xDB3CE5DFC0641ECD

# Expected outputs
dat_402710 = read_mem(0x00402710, 16)  # Feistel expected
dat_402720 = read_mem(0x00402720, 16)  # VM expected (local_c0/uStack_b8)
dat_402730 = read_mem(0x00402730, 16)  # VM expected (local_b0/uStack_a8)

# Flag derivation constants
dat_4026c0 = struct.unpack('<I', read_mem(0x004026c0, 4))[0]  # 0x5B36C144
dat_4026c4 = struct.unpack('<I', read_mem(0x004026c4, 4))[0]  # 0x538A3AD4
dat_4026c8 = struct.unpack('<I', read_mem(0x004026c8, 4))[0]  # 0xCAD5668F
dat_4026cc = struct.unpack('<I', read_mem(0x004026cc, 4))[0]  # 0x1B4770AF
dat_4026d0 = read_mem(0x004026d0, 16)  # stream key material
dat_4026e0 = read_mem(0x004026e0, 12)  # rotation params
dat_402740 = read_mem(0x00402740, 16)  # final XOR key

# Data for flag generation at 0x4021e0 and 0x4025e0
data_4021e0 = read_mem(0x004021e0, 0x500)
data_4025e0 = read_mem(0x004025e0, 0x100)

print(f"[*] Binary loaded, segments: {len(segments)}")
print(f"[*] DAT_402710 (Feistel expected): {dat_402710.hex()}")
print(f"[*] DAT_402720 (VM expected c0/b8): {dat_402720.hex()}")
print(f"[*] DAT_402730 (VM expected b0/a8): {dat_402730.hex()}")

# ─── FUN_00400f40: S-box substitution ───
def sbox_sub(x, sbox):
    return (sbox[(x >> 16) & 0xff] << 16) | \
           (sbox[(x >> 8) & 0xff] << 8) | \
           (sbox[x & 0xff]) | \
           (sbox[(x >> 24) & 0xff] << 24)

# ─── FUN_00400f80: Feistel round function ───
def feistel_round(p1, p2, p3, p4_bytes, s1, s2):
    # p4 is array of rotation amounts
    r0 = p4_bytes[0]
    r1 = p4_bytes[1]
    r2 = p4_bytes[2]
    r3 = p4_bytes[3]
    r4 = p4_bytes[4]
    
    v = sbox_sub(ROL(u32(p1 ^ p2), r0), s1)
    v1 = u32(v + p3)
    v = sbox_sub(u32(ROL(p2, r2) ^ v1 ^ ROL(v1, r1)), s2)
    v1 = u32(ROL(p3, r3) + v)
    return u32(ROL(v1, r4) ^ v1)

# ═══════════════════════════════════════
#  PART 1: Reverse Feistel Network
# ═══════════════════════════════════════
print("\n[*] Reversing Feistel Network...")

# Expected Feistel output = DAT_00402710 (16 bytes as 4 uint32 LE)
fe = struct.unpack('<4I', dat_402710)
# local_f0, uStack_ec, uStack_e8, uStack_e4
# After Feistel, the output is stored as:
# local_f0 = uVar33 (final), uStack_ec = uVar43 (final)
# uStack_e8, uStack_e4

# The Feistel processes local_a0[2], local_a0[3] (input bytes 8-15)
# uVar43 = local_a0[2], uVar33 = local_a0[3] initially

# From Ghidra: 10 rounds (0..9), checking extraout_x11 for odd/9
# The loop structure swaps based on round parity
# After analysis: it's a 10-round Feistel with alternating application

# Expected final state
exp_f0 = fe[0]  # local_f0
exp_ec = fe[1]  # uStack_ec
exp_e8 = fe[2]  # uStack_e8
exp_e4 = fe[3]  # uStack_e4

# Forward emulate Feistel to understand structure
# The Feistel iterates through rounds 0..9
# Each round: F1 applied to uVar43, F2 applied to uVar33
# Then XOR with the other half

# Looking at the Ghidra output more carefully:
# Round processes: 
#   puVar35 starts at DAT_004013c0 (offset 0), puVar32 at DAT_00401460
#   Each round advances puVar35 by 16 bytes (4 uint32s) and puVar32 by 10 bytes

# The round function output depends on the current halves
# Let's trace through the Feistel direction

# After the loop ends with extraout_x11==9:
# uStack_e4 = extraout_w9, local_f0 = uVar33, uStack_ec = uVar43

# For reversing: we need to work backwards
# Given expected outputs, find input bytes 8-15

# Let me define a forward Feistel to verify understanding first
def feistel_encrypt(a0_2, a0_3):
    """Forward Feistel: takes input[8:12] and input[12:16] as uint32s"""
    uVar43 = a0_2
    uVar33 = a0_3
    
    for rnd in range(10):
        k_off = rnd * 4
        p_off = rnd * 10
        
        F1 = feistel_round(uVar43, feistel_K[k_off], feistel_K[k_off+2],
                           feistel_params[p_off:p_off+5], sbox1, sbox2)
        F2 = feistel_round(uVar33, feistel_K[k_off+1], feistel_K[k_off+3],
                           feistel_params[p_off+5:p_off+10], sbox1, sbox2)
        
        # XOR operations based on round parity/structure
        # From Ghidra: uStack_e8 = F2(uVar33,...) ^ extraout_w13
        # extraout_w13 from F1 call... this needs deeper analysis
        
        # Actually, re-reading Ghidra more carefully:
        # The while(true) loops suggest: 
        # Apply F1 to uVar43, get result
        # Apply F2 to uVar33 (using result from F1), get uStack_e8
        # uStack_e8 ^= extraout_w13 (which is some side-output from F2)
        # Check (extraout_x11 & 1): if odd, break inner; if extraout_x11==9, break outer
        # Swap assignments depending on path
        
        # This is too complex from Ghidra alone. Let me try the approach from check.py
        # but fix the key issues
        
        new_uVar43 = uVar43 ^ F1  # simplified - may not be exact
        new_uVar33 = uVar33 ^ F2
        
        if rnd % 2 == 0:
            uVar43 = new_uVar43
            uVar33 = new_uVar33
        else:
            uVar43 = new_uVar33
            uVar33 = new_uVar43
    
    return uVar43, uVar33

# ═══════════════════════════════════════
#  PART 2: VM Instruction Decryption
# ═══════════════════════════════════════
print("[*] Decrypting VM instructions...")

# From Ghidra lines 303-327:
# The VM loop reads 8-byte instructions from DAT_004016d0
# Each instruction is decrypted using a stream cipher involving:
# - uVar40 = PRNG state (starts at 0x25390348)
# - DAT_004026f0/f8 = NEON shift amounts
# - DAT_00402700 = XOR mask (0xDB3CE5DFC0641ECD)

# The NEON_ushl duplicates uVar40 to both 32-bit lanes of a 64-bit value
# then shifts by the amounts in DAT_004026f0/f8

# DAT_004026f0 = 0xFFFFFF F800000000 -> shift amounts
# As two signed 32-bit: 0x00000000 and 0xFFFFFFF8 = -8
# DAT_004026f8 = 0xFFFFFFE8FFFFFFF0 -> -16 (low32) and -24 (high32) 
# Wait, NEON_ushl with negative = right shift

# So:
# uVar81 = ushl(dup(uVar40), dat_4026f0) -> low32: uVar40 << 0, high32: uVar40 >> 8
# uVar84 = ushl(dup(uVar40), dat_4026f8) -> low32: uVar40 >> 16, high32: uVar40 >> 24
# Actually dat_4026f0 as two int32: low=0x00000000, high=0xFFFFFFF8=-8

s0_lo = struct.unpack_from('<i', read_mem(0x004026f0, 4), 0)[0]  # 0
s0_hi = struct.unpack_from('<i', read_mem(0x004026f4, 4), 0)[0]  # -8
s1_lo = struct.unpack_from('<i', read_mem(0x004026f8, 4), 0)[0]  # -16
s1_hi = struct.unpack_from('<i', read_mem(0x004026fc, 4), 0)[0]  # -24

print(f"  Shift amounts: {s0_lo}, {s0_hi}, {s1_lo}, {s1_hi}")

# XOR key bytes from DAT_00402700
xor_key = dat_402700  # 8 bytes: cd 1e 64 c0 df e5 3c db

def neon_ushl_u32(val, shift):
    """NEON unsigned shift left (negative = right shift) on 32-bit lane"""
    val = val & M32
    if shift >= 0:
        return u32(val << shift)
    else:
        return val >> (-shift)

def decrypt_vm_insn(raw_qword, uVar40):
    """Decrypt one 8-byte VM instruction"""
    # NEON_ushl creates shift results
    v81_lo = neon_ushl_u32(uVar40, s0_lo)  # uVar40 << 0
    v81_hi = neon_ushl_u32(uVar40, s0_hi)  # uVar40 >> 8
    v84_lo = neon_ushl_u32(uVar40, s1_lo)  # uVar40 >> 16  
    v84_hi = neon_ushl_u32(uVar40, s1_hi)  # uVar40 >> 24

    # From Ghidra lines 326-335:
    # bVar52 = (byte)(uVar81 >> 0x20) = high32 of v81 = v81_hi & 0xff
    # bVar53 = (byte)(uVar84 >> 0x20) = v84_hi & 0xff
    # The raw instruction bytes are XOR'd with xor_key bytes and shifted uVar40 bytes
    
    raw_bytes = list(struct.pack('<Q', raw_qword))
    dec = [0] * 8
    
    # byte 0: raw ^ xor_key[0] ^ (byte)uVar81 = raw ^ xor_key[0] ^ (v81_lo & 0xff)
    # byte 1: raw ^ xor_key[1] ^ bVar52 = raw ^ xor_key[1] ^ (v81_hi & 0xff)
    # byte 2: raw ^ xor_key[2] ^ (byte)uVar84 = raw ^ xor_key[2] ^ (v84_lo & 0xff)
    # byte 3: raw ^ xor_key[3] ^ bVar53 = raw ^ xor_key[3] ^ (v84_hi & 0xff)
    # byte 4: raw ^ xor_key[4] ^ (byte)uVar81 = raw ^ xor_key[4] ^ (v81_lo & 0xff)
    # byte 5: raw ^ xor_key[5] ^ bVar52 = raw ^ xor_key[5] ^ (v81_hi & 0xff)
    # byte 6: raw ^ xor_key[6] ^ (byte)uVar84 = raw ^ xor_key[6] ^ (v84_lo & 0xff)
    # byte 7: raw ^ xor_key[7] ^ bVar53 = raw ^ xor_key[7] ^ (v84_hi & 0xff)
    
    shifts = [v81_lo & 0xff, v81_hi & 0xff, v84_lo & 0xff, v84_hi & 0xff,
              v81_lo & 0xff, v81_hi & 0xff, v84_lo & 0xff, v84_hi & 0xff]
    
    for i in range(8):
        dec[i] = raw_bytes[i] ^ xor_key[i] ^ shifts[i]
    
    return struct.unpack('<I', bytes(dec[:4]))[0], struct.unpack('<I', bytes(dec[4:]))[0]

# Now decode all VM instructions
uVar40 = 0x25390348
uVar37_val = 0x6d2b79f5
ip = 0
instructions = []

while ip < 0xfc8:
    raw = struct.unpack_from('<Q', vm_data, ip)[0]
    lo32, hi32 = decrypt_vm_insn(raw, uVar40)
    
    # Parse decoded instruction
    # lo32 contains: opcode(byte0), reg1 fields, etc.
    # hi32 contains: imm32
    # But the exact field layout from Ghidra:
    # uVar41 = uVar83 & 0xff = opcode area
    # uVar83 is built from decoded bytes 0-2
    # uVar34 is built from decoded bytes 4-7
    
    dec_bytes = struct.pack('<II', lo32, hi32)
    
    # From Ghidra: uVar83 = CONCAT of decoded bytes 0,1,2
    # uVar34 = CONCAT of decoded bytes 4,5,6,7
    # uVar41 = uVar83 & 0xff = decoded byte 0
    # reg1 = (uVar83 & 0xff00) >> 8 & 7 = (decoded byte 1) & 7  
    # reg2 = decoded byte 2 & 7
    # shift = decoded byte 3 & 0x1f
    # imm32 = hi32 = uVar34

    opcode = dec_bytes[0] & 0xff
    reg1 = (dec_bytes[1]) & 7
    reg2 = (dec_bytes[2]) & 7
    shift = (dec_bytes[3]) & 0x1f
    imm32 = hi32
    
    instructions.append({
        'opcode': opcode, 'reg1': reg1, 'reg2': reg2,
        'shift': shift, 'imm32': imm32, 'ip': ip
    })
    
    if opcode == 0xff:
        break
    
    # Update PRNG: uVar40 = ROL(uVar34 ^ uVar41<<24 ^ uVar40 ^ ip, 7) + uVar37
    # From Ghidra line 424: uVar40 = uVar34 ^ uVar41 << 0x18 ^ uVar40 ^ (uint)lVar27
    # line 426: uVar40 = ROL(uVar40, 7) + (int)uVar37
    uVar40 = u32(imm32 ^ (opcode << 24) ^ uVar40 ^ ip)
    uVar40 = u32(ROL(uVar40, 7) + uVar37_val)
    
    ip += 8

print(f"[*] Decoded {len(instructions)} VM instructions")

# Print first few for debugging
for i, ins in enumerate(instructions[:10]):
    print(f"  [{i:3d}] op={ins['opcode']:3d} r1={ins['reg1']} r2={ins['reg2']} "
          f"sh={ins['shift']:2d} imm=0x{ins['imm32']:08x}")
print(f"  ... last op={instructions[-1]['opcode']}")

# ═══════════════════════════════════════
#  PART 2b: Reverse VM
# ═══════════════════════════════════════

# Switch table at 0x4010d0 maps (opcode-1) to case offsets
# switch_tbl = [0x35, 0x2e, 0x28, 0x21, 0x17, 0x10, 0x0b, 0x06, 0x00, 0x3c, 0x46]
# Each value * 4 + 0x400a04 gives the case address
# case 0x400a04 + val*4:
# Index 0 (op=1): 0x35*4+0x400a04 = 0x400ad8 -> XOR reg
# Index 1 (op=2): 0x2e*4+0x400a04 = 0x400abc -> ADD reg  
# Index 2 (op=3): 0x28*4+0x400a04 = 0x400aa4 -> ROR
# Index 3 (op=4): 0x21*4+0x400a04 = 0x400a88 -> SBOX+XOR (sbox3)
# Index 4 (op=5): 0x17*4+0x400a04 = 0x400a60 -> ROL+XOR+ADD
# Index 5 (op=6): 0x10*4+0x400a04 = 0x400a44 -> SWAP
# Index 6 (op=7): 0x0b*4+0x400a04 = 0x400a30 -> XOR imm
# Index 7 (op=8): 0x06*4+0x400a04 = 0x400a1c -> ADD imm
# Index 8 (op=9): 0x00*4+0x400a04 = 0x400a04 -> MUL
# Index 9 (op=10): 0x3c*4+0x400a04 = 0x400af4 -> ADD+ROL+XOR
# Index 10 (op=11): 0x46*4+0x400a04 = 0x400b1c -> SBOX4+ROL+ADD+XOR

# Map actual case addresses to operations:
case_map = {}
for idx, val in enumerate(switch_tbl):
    addr = val * 4 + 0x400a04
    case_map[idx] = addr

# From Ghidra, the opcode dispatching:
# if uVar41 >= 12: junk instruction (op >= 0x0c)
# if uVar41 == 0xff: break
# if uVar41 == 0 (uVar1 == 0-1 = underflow): MOV reg = imm32
# if 1 <= uVar41 <= 11: switch on (uVar41-1) using switch_tbl

print("\n[*] Reversing VM execution...")

# Expected VM output
# local_c0/uStack_b8 must match DAT_00402720/UNK_00402728
# local_b0/uStack_a8 must match DAT_00402730/UNK_00402738
exp_c0 = struct.unpack('<Q', dat_402720[:8])[0]
exp_b8 = struct.unpack('<Q', dat_402720[8:16])[0]
exp_b0 = struct.unpack('<Q', dat_402730[:8])[0]
exp_a8 = struct.unpack('<Q', dat_402730[8:16])[0]

print(f"  Expected local_c0 = 0x{exp_c0:016x}")
print(f"  Expected uStack_b8 = 0x{exp_b8:016x}")
print(f"  Expected local_b0 = 0x{exp_b0:016x}")
print(f"  Expected uStack_a8 = 0x{exp_a8:016x}")

# The VM has 8 registers and operates on local_c0 (4 uint32s at offsets 0,4,8,12)
# Plus local_b0/uStack_a8 (4 uint32s at offsets 16,20,24,28)
# Wait - from Ghidra: local_c0 is 8 bytes, uStack_b8 is 8 bytes -> 16 bytes total
# local_b0 is 8 bytes, uStack_a8 is 8 bytes -> 16 bytes total
# VM regs array = local_c0 (8 bytes) + uStack_b8 (8 bytes) = 4 uint32 registers
# But code accesses via uVar28*4 with uVar28 up to 7 -> 8 registers

# From Ghidra line 301-311:
# local_c0 = CONCAT44(uStack_8c, local_90) -> from input[0:8] (local_a0[0..1]) via local_90/uStack_8c
# uStack_b8 = CONCAT44(local_84, uStack_88) -> from input via local_84/uStack_88
# local_b0 = 0, uStack_a8 = 0
# Wait - local_90, uStack_8c, uStack_88, local_84 come from input[16:32]

# So the VM register file is:
# regs[0..1] = local_c0 = input[16:24] interpreted as 2 uint32 LE
# regs[2..3] = uStack_b8 = input[24:32] interpreted as 2 uint32 LE  
# regs[4..5] = local_b0 = 0, 0
# regs[6..7] = uStack_a8 = 0, 0

# After VM execution:
# regs[0..1] must equal DAT_00402720 first 8 bytes
# regs[2..3] must equal DAT_00402720 last 8 bytes (UNK_00402728)
# regs[4..5] must equal DAT_00402730 first 8 bytes
# regs[6..7] must equal DAT_00402730 last 8 bytes (UNK_00402738)

# Expected register values after VM:
exp_regs = list(struct.unpack('<8I', dat_402720 + dat_402730))
print(f"  Expected regs: {[hex(r) for r in exp_regs]}")

# Now reverse the VM
regs = list(exp_regs)

for insn in reversed(instructions):
    op = insn['opcode']
    r1 = insn['reg1']
    r2 = insn['reg2']
    sh = insn['shift']
    imm = insn['imm32']
    
    if op == 0xff:
        continue
    
    if op == 0 or op > 11:
        # op==0: MOV r1, imm32 (not reversible in general, skip if it's load)
        # op >= 12: junk instruction
        if op >= 12:
            # Junk: local_c0 ^= 0x13579bdf, local_c0[1] += 0x2468ace0
            regs[0] ^= 0x13579bdf
            regs[1] = u32(regs[1] - 0x2468ace0)
        continue
    
    # Use switch table to determine actual operation
    case_addr = case_map[op - 1]
    
    if case_addr == 0x400ad8:  # op=1: XOR reg: regs[r1] ^= regs[r2]
        regs[r1] ^= regs[r2]
        regs[r1] = u32(regs[r1])
    elif case_addr == 0x400abc:  # op=2: ADD reg: regs[r1] += regs[r2]
        regs[r1] = u32(regs[r1] - regs[r2])
    elif case_addr == 0x400aa4:  # op=3: ROR: regs[r1] = ROR(regs[r1], -shift)
        # Forward: regs[r1] = val >> (-sh & 0x1f) | val << (32 - (-sh & 0x1f))
        # That's ROR(val, -sh & 0x1f) which is ROL(val, sh)
        # Reverse: ROL -> ROR, i.e., ROR(regs[r1], sh)
        actual_sh = (-sh) & 0x1f
        regs[r1] = ROL(regs[r1], actual_sh)  # reverse of ROR
    elif case_addr == 0x400a88:  # op=4: SBOX: regs[r1] = sbox3_sub(regs[r1] ^ imm)
        # Reverse: regs[r1] = inv_sbox3_sub(regs[r1]) ^ imm
        regs[r1] = sbox_sub(regs[r1], inv_sbox3) ^ imm
    elif case_addr == 0x400a60:  # op=5: regs[r1] = (ROL(regs[r2], -sh&0x1f) ^ regs[r1]) + imm
        # Wait, from Ghidra line 363-366:
        # uVar1 = regs[r2]
        # regs[r1] = (ROR(uVar1, -sh) ^ regs[r1]) + imm
        # ROR with -sh means: uVar1 >> (-sh & 0x1f) | uVar1 << (32 - (-sh & 0x1f))
        # Reverse: regs[r1] = ROR_inv(regs[r1] - imm) ... but r2 is also involved
        # Forward: regs[r1] = (ROL(regs[r2], sh) ^ old_regs[r1]) + imm
        # Actually ROR(x, -sh) with unsigned sh... let me re-check
        # -(uint)*param_4 & 0x1f = (-sh) & 0x1f
        actual_sh = (-sh) & 0x1f
        # Forward: new = (ROR(regs[r2], actual_sh) ^ old_r1) + imm 
        # But in forward, regs[r2] is read BEFORE any modification
        # Reverse: old_r1 = (new - imm) ^ ROR(regs[r2], actual_sh)
        # Since r2 is not modified, regs[r2] is still the same
        regs[r1] = u32(u32(regs[r1] - imm) ^ ROR(regs[r2], actual_sh))
    elif case_addr == 0x400a44:  # op=6: SWAP: regs[r1], regs[r2] = regs[r2], regs[r1]
        regs[r1], regs[r2] = regs[r2], regs[r1]
    elif case_addr == 0x400a30:  # op=7: XOR imm: regs[r1] ^= imm
        regs[r1] ^= imm
        regs[r1] = u32(regs[r1])
    elif case_addr == 0x400a1c:  # op=8: ADD imm: regs[r1] += imm
        regs[r1] = u32(regs[r1] - imm)
    elif case_addr == 0x400a04:  # op=9: MUL: regs[r1] *= (imm | 1)
        mult = imm | 1
        inv_m = modinv(mult, 1 << 32)
        regs[r1] = u32(regs[r1] * inv_m)
    elif case_addr == 0x400af4:  # op=10: ADD+ROL+XOR
        # Forward: val = regs[r1] + regs[r2]; regs[r1] = ROR(val, -sh) ^ imm
        actual_sh = (-sh) & 0x1f
        # Reverse: val = ROR_inv(regs[r1] ^ imm) = ROL(regs[r1] ^ imm, actual_sh)
        val = ROL(regs[r1] ^ imm, actual_sh)
        regs[r1] = u32(val - regs[r2])
    elif case_addr == 0x400b1c:  # op=11: Complex SBOX4+ROL
        # Forward (Ghidra lines 401-407):
        # iVar23 = sbox4_sub(regs[r1])  // using sbox at 0x4015d0
        # regs[r1] = (ROR(regs[r2_calc], -sh) + iVar23) ^ imm
        # This is very complex, involves extraout_x14 for r2 register
        # Simplified: reverse using inv_sbox4
        actual_sh = (-sh) & 0x1f
        # From code: regs[r1] = (ROL(regs[extraout_x14/4], sh_neg) + sbox4_sub(old_r1)) ^ imm
        # This needs the value of extraout_x14 which we don't easily have
        # For now, use r2 as the second register
        val = regs[r1] ^ imm
        # We need sbox4_sub(old_r1), but old_r1 is what we're solving for
        # val = ROR(regs[r2], actual_sh) + sbox4_sub(old_r1)
        # sbox4_sub(old_r1) = val - ROR(regs[r2], actual_sh)
        sbox_val = u32(val - ROR(regs[r2], actual_sh))
        regs[r1] = sbox_sub(sbox_val, inv_sbox4)

# After reversing VM, regs[0..1] should be input[16:24] and regs[2..3] = input[24:32]
# regs[4..7] should be 0 (initial values)

print(f"\n[*] Reversed VM regs: {[hex(r) for r in regs]}")

# Input bytes 16-31 from VM
vm_input = struct.pack('<4I', regs[0], regs[1], regs[2], regs[3])
print(f"  VM input (bytes 16-31): {vm_input}")

# ═══════════════════════════════════════
#  PART 1b: Reverse Feistel  
# ═══════════════════════════════════════
# Expected output = DAT_00402710 as 4 uint32 LE
# The Feistel takes input[8:12] and input[12:16] (as uint32 LE)

# Feistel output: local_f0, uStack_ec, uStack_e8, uStack_e4
# After 10 rounds, from Ghidra:
# The final values map to: local_f0=last_uVar33, uStack_ec=last_uVar43, 
# uStack_e8 and uStack_e4 are the other pair

# For a standard Feistel reversal with the round function known:
exp_feistel = struct.unpack('<4I', dat_402710)
print(f"\n[*] Reversing Feistel...")
print(f"  Expected: {[hex(x) for x in exp_feistel]}")

# The Feistel is actually on 2 values (not 4):
# Input: uVar43 = input[8:12], uVar33 = input[12:16]
# After processing, output stored as local_f0, uStack_ec, uStack_e8, uStack_e4
# But only uVar43 and uVar33 are the active state (2 uint32s), 
# the other 2 seem to be intermediate values

# Given the complexity, let me try brute force or SAT approach
# Actually, the Feistel round function is deterministic given keys
# If we know the expected output and can invert, we can find input

# For now, try the approach from check.py with corrected parameters
# From check.py mapping:
X0_new = exp_feistel[3]
X1_new = exp_feistel[2]
X2 = exp_feistel[1]
X3 = exp_feistel[0]

# From the original check.py logic (may need adjustment):
for rnd in range(9, -1, -1):
    k_off = rnd * 4
    p_off = rnd * 10
    
    F1 = feistel_round(X2, feistel_K[k_off], feistel_K[k_off+2],
                       feistel_params[p_off:p_off+5], sbox1, sbox2)
    F2 = feistel_round(X3, feistel_K[k_off+1], feistel_K[k_off+3],
                       feistel_params[p_off+5:p_off+10], sbox1, sbox2)
    
    orig_X0 = X0_new ^ F1
    orig_X1 = X1_new ^ F2
    
    if rnd > 0:
        X0_new = X2
        X1_new = X3
        X2 = orig_X0
        X3 = orig_X1
    else:
        X2 = orig_X0
        X3 = orig_X1

feistel_input = struct.pack('<II', X2, X3)  # input[8:16]
print(f"  Feistel input (bytes 8-15): {feistel_input}")

# ═══════════════════════════════════════
#  First 8 bytes: XOR with bait string  
# ═══════════════════════════════════════
bait = b"zo21_parrot_loot_fake_way_out_xx"
# Input must satisfy: XOR with bait != all zeros (trivially true for any different input)
# The first 8 bytes aren't directly constrained beyond being printable and part of flag format

# Actually wait - the input IS the flag passphrase. The flag is DERIVED from correct input.
# Looking at the flag derivation (lines 576-677 in Ghidra):
# If verification passes, it generates the flag string from input + Feistel output

# Let me just construct the 32-byte input:
# bytes 0-7: need to figure out (from bait XOR + flag prefix?)
# bytes 8-15: from Feistel reversal  
# bytes 16-31: from VM reversal

# Actually, re-reading: the binary says "32-rune course" = the passphrase
# The FLAG is printed after deriving it from the passphrase
# The passphrase format is likely: RS{...} or similar, 32 chars total

# Let's try: maybe bytes 0-7 come from the bait string pattern  
# The bait is "zo21_parrot_loot_fake_way_out_xx" (31 chars + null? or 32)
# Actually it's exactly 32 bytes: "zo21_parrot_loot_fake_way_out_xx"

# The passphrase should produce printable flag
# Let's try assembling what we have:
input_bytes = bytearray(32)

# Bytes 8-15 from Feistel
input_bytes[8:16] = struct.pack('<II', X2, X3)

# Bytes 16-31 from VM
input_bytes[16:32] = struct.pack('<4I', regs[0], regs[1], regs[2], regs[3])

# For bytes 0-7, we need more analysis
# Let's check if the bait string's first 8 bytes work
input_bytes[0:8] = bait[0:8]  # "zo21_par"

print(f"\n[*] Assembled input (tentative):")
print(f"  Hex: {input_bytes.hex()}")
try:
    print(f"  ASCII: {input_bytes.decode('ascii', errors='replace')}")
except:
    pass

# Now try to derive the flag using the forward path
print("\n[*] Attempting flag derivation...")
# This would require running the flag generation code from Ghidra
# For now, let's output what we have
print(f"\n[+] Passphrase bytes 8-15: {input_bytes[8:16].hex()}")
print(f"[+] Passphrase bytes 16-31: {input_bytes[16:32].hex()}")
print(f"[+] Passphrase attempt: {input_bytes.decode('ascii', errors='replace')}")
