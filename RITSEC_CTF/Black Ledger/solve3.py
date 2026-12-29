import struct, os

M32 = 0xFFFFFFFF
def u32(x): return x & M32
def ROL(x, n):
    n &= 0x1f; return u32((x << n) | (x >> (32 - n))) if n else x

_dir = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(_dir, 'black_ledger'), 'rb') as f:
    elf = f.read()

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

# Since we can't easily emulate on Windows, let's try another approach:
# We know the EXPECTED states after Feistel and VM from the verification constants.
# Given those expected states, we can directly run the flag derivation code (lines 576-677).

# Expected states after verification passes:
# Feistel output: local_f0, uStack_ec, uStack_e8, uStack_e4
dat_402710 = read_mem(0x00402710, 16)
fe = struct.unpack('<4I', dat_402710)
local_f0, uStack_ec, uStack_e8, uStack_e4 = fe

# VM output: local_c0, uStack_b8, local_b0, uStack_a8 
dat_402720 = read_mem(0x00402720, 16)
dat_402730 = read_mem(0x00402730, 16)
vm_out = struct.unpack('<4I', dat_402720)
vm_out2 = struct.unpack('<4I', dat_402730)

# We need to try different bytes 0-7 to find the correct flag
# The flag derivation from Ghidra (lines 576-677):

# First, try the most likely passphrase
candidates = [
    b"zo21_parrot_loot" + b"utinyroutes1701!",  # Same first 16 as bait
    b"zo21_mutinyroute" + b"utinyroutes1701!",
    b"zo21_mutiny_rout" + b"utinyroutes1701!",
]

sbox4 = list(read_mem(0x004015d0, 256))
data_4021e0 = read_mem(0x004021e0, 0x500)
data_4025e0 = read_mem(0x004025e0, 0x100)

# Flag derivation constants
XOR1 = struct.unpack('<I', read_mem(0x004026c0, 4))[0]  # 0x5B36C144
ADD1 = struct.unpack('<I', read_mem(0x004026c4, 4))[0]  # 0x538A3AD4
XOR2 = struct.unpack('<I', read_mem(0x004026c8, 4))[0]  # 0xCAD5668F
ADD2 = struct.unpack('<I', read_mem(0x004026cc, 4))[0]  # 0x1B4770AF

dat_4026d0 = read_mem(0x004026d0, 16)
dat_4026e0 = list(read_mem(0x004026e0, 12))
dat_402740 = read_mem(0x00402740, 16)

def sbox_sub(x, sbox):
    return (sbox[(x >> 16) & 0xff] << 16) | \
           (sbox[(x >> 8) & 0xff] << 8) | \
           (sbox[x & 0xff]) | \
           (sbox[(x >> 24) & 0xff] << 24)

def try_derive_flag(passphrase):
    """Try to derive the flag from a 32-byte passphrase"""
    a0 = struct.unpack('<8I', passphrase)
    
    # From Ghidra line 576-585: compute local_c0 and uStack_b8 for flag gen
    # local_c0._0_4_ = a0[0] ^ uVar33 ^ 0x5B36C144
    # local_c0._4_4_ = a0[1] + 0x538A3AD4 + uVar43
    # uStack_b8._0_4_ = local_c8 ^ uStack_8c ^ 0xCAD5668F
    # uStack_b8._4_4_ = local_c4 + local_84 + 0x1B4770AF
    
    # But what are uVar33, uVar43, local_c8, uStack_8c, local_c4, local_84?
    # uVar33 and uVar43 are the LAST values from the Feistel loop
    # After the Feistel loop (from line 300, 308-309):
    # local_f0 = uVar33, uStack_ec = uVar43
    # So uVar33 = local_f0, uVar43 = uStack_ec
    
    uVar33 = local_f0  # from Feistel
    uVar43 = uStack_ec  # from Feistel
    
    # local_c8, local_c4 come from VM output (local_b0/uStack_a8)
    # From line 445-446: local_c8 = (uint)uStack_a8, local_c4 = (int)(uStack_a8 >> 32)
    # But AFTER the VM loop, these are updated
    
    # uStack_8c and local_84 come from input local_90/uStack_88
    # From line 301-302: 
    # local_c0 = CONCAT44(uStack_8c, local_90) 
    # uStack_b8 = CONCAT44(local_84, uStack_88)
    # local_90, uStack_8c, uStack_88, local_84 correspond to a0[4], a0[5], a0[6], a0[7]
    # = bytes 16-31 of input
    
    local_90 = a0[4]  # bytes 16-19
    uStack_8c = a0[5]  # bytes 20-23
    uStack_88 = a0[6]  # bytes 24-27
    local_84 = a0[7]   # bytes 28-31
    
    # But wait - local_c8/local_c4 come from the VM output
    # After VM: local_b0 and uStack_a8 hold VM output regs[4..7]
    # From line 445-446:
    # local_c8 = (uint)uStack_a8 = vm_out2_low32
    # local_c4 = upper32 of uStack_a8
    
    local_c8 = vm_out2[2]  # from local_b0/uStack_a8 at offset 16+
    local_c4 = vm_out2[3]
    
    # Now compute flag derivation initial state
    # local_c0._0_4_ = a0[0] ^ uVar33 ^ XOR1
    c0_lo = u32(a0[0] ^ uVar33 ^ XOR1)
    # local_c0._4_4_ = a0[1] + ADD1 + uVar43
    c0_hi = u32(a0[1] + ADD1 + uVar43)
    
    # uStack_b8._0_4_ = local_c8 ^ uStack_8c ^ XOR2
    b8_lo = u32(local_c8 ^ uStack_8c ^ XOR2)
    # uStack_b8._4_4_ = local_c4 + local_84 + ADD2
    b8_hi = u32(local_c4 + local_84 + ADD2)
    
    local_c0 = (c0_hi << 32) | c0_lo
    uStack_b8 = (b8_hi << 32) | b8_lo
    
    # local_e0 is a byte array formed from VM output regs (the verified state)
    # From lines 429-454: local_e0 = bytes of local_c0(VM) + uStack_b8(VM) + local_b0(VM) + uStack_a8(VM)
    # These are the VM output values that PASSED verification
    # vm_out = [regs0, regs1, regs2, regs3] from DAT_00402720
    # vm_out2 = [regs4, regs5, regs6, regs7] from DAT_00402730
    local_e0 = struct.pack('<4I', vm_out[0], vm_out[1], vm_out[2], vm_out[3])
    local_e0 += struct.pack('<4I', vm_out2[0], vm_out2[1], vm_out2[2], vm_out2[3])
    
    # puVar36 = &local_f0 -> Feistel output as uint32 array
    puVar36 = [local_f0, uStack_ec, uStack_e8, uStack_e4]
    
    # puVar38 = &UNK_004025e0 -> data from binary
    puVar38 = data_4025e0
    
    # puVar32 = &DAT_004021e0 -> data from binary
    puVar32 = data_4021e0
    
    # The flag derivation loop from lines 586-606:
    # 12 iterations, modifying local_c0 (as 4 uint32s)
    # local_c0 is used as a 4-element uint32 array here
    c0_regs = [c0_lo, c0_hi, b8_lo, b8_hi]
    
    # puVar29 = &DAT_004015d0 (sbox4) -> but gets updated by extraout_x1
    # For now assume it stays as sbox4
    
    # dat_4026e0 = rotation parameters
    rot_params = dat_4026e0
    uVar37_flag = 7  # initial value

    for idx in range(12):
        uVar33_idx = idx
        uVar42 = idx & 3
        lVar27 = uVar42 * 4  # byte offset
        uVar30 = idx & 3
        uVar43_idx = uVar33_idx & 3
        next_idx = idx + 1
        
        # local_e0 indexed as uint32 at (next_idx & 7) * 4
        e0_idx = (next_idx) & 7
        e0_val = struct.unpack_from('<I', local_e0, e0_idx * 4)[0]
        
        # puVar38 at ((idx+2) & 3) * 4 + 0xe0
        p38_off = ((idx + 2) & 3) * 4 + 0xe0
        p38_val = struct.unpack_from('<I', puVar38, p38_off)[0] if p38_off + 4 <= len(puVar38) else 0
        
        # puVar36[uVar42]
        pv36_val = puVar36[uVar42]
        
        # c0_regs at lVar27/4
        c0_reg_idx = uVar42
        
        uVar33_new = e0_val ^ p38_val ^ pv36_val ^ c0_regs[c0_reg_idx]
        
        # Rotation
        uVar40 = (-int(uVar37_flag)) & 0x1f
        uVar33_new = u32((uVar33_new >> uVar40) | (uVar33_new << (32 - uVar40)))
        c0_regs[c0_reg_idx] = uVar33_new
        
        # S-box substitution
        p38_xor_off = uVar30 * 4 + 0xe0
        p38_xor_val = struct.unpack_from('<I', puVar38, p38_xor_off)[0] if p38_xor_off + 4 <= len(puVar38) else 0
        iVar23 = sbox_sub(uVar33_new ^ p38_xor_val, sbox4)
        
        # Add to next register
        next_reg = ((uVar43_idx + 1) & 3)
        c0_regs[next_reg] = u32(c0_regs[next_reg] + iVar23)
        
        # Update uVar37_flag (rotation param) from dat_4026e0
        if idx < len(rot_params):
            uVar37_flag = rot_params[idx]
    
    # After the 12-iteration loop: 
    # c0_regs[0..3] contain the modified state
    uVar43_f = c0_regs[0]
    uVar40_f = c0_regs[1]
    uVar33_f = c0_regs[2]
    uVar34_f = c0_regs[3]
    
    # Flag generation loop from lines 612-626: 27 iterations
    # Generates 27 bytes into puVar26
    flag_bytes = bytearray(27)
    
    for i in range(27):
        iVar23 = u32(uVar43_f + uVar34_f)
        b = ((iVar23 >> 16) ^ (iVar23 >> 8) ^ iVar23 ^ (iVar23 >> 24)) & 0xff
        flag_bytes[i] = b
        
        uVar41 = uVar34_f ^ uVar40_f
        uVar31 = uVar43_f ^ uVar33_f
        uVar33_f = u32(uVar31 ^ (uVar40_f << 9))
        uVar34_f = ROL(uVar41, 11)
        
        # puVar32 at (i & 3) * 4 + 0x4e0
        p32_off = (i & 3) * 4 + 0x4e0
        p32_val = struct.unpack_from('<I', puVar32, p32_off)[0]
        
        # puVar36_val = extraout_x8_03[i & 3] -> this is puVar36 which is local_f0 array
        pv36_val = puVar36[i & 3]
        
        uVar43_f = u32((uVar41 ^ uVar43_f) + p32_val + pv36_val)
        
        # uVar40 update
        e0_off = ((i + 2) & 7) * 4
        e0_val = struct.unpack_from('<I', local_e0, e0_off)[0]
        uVar40_f = uVar31 ^ uVar40_f ^ e0_val
    
    # XOR with dat_402740 (16 bytes for first 16, then rest at puVar32 + 0x4f0)
    xor_key = dat_402740  # 16 bytes
    result = bytearray(27)
    for i in range(16):
        result[i] = flag_bytes[i] ^ xor_key[i]
    
    # Remaining bytes 16-26: XOR with dat_4026e0 (which corresponds to 0x4021e0 + 0x4f0 + 16)
    # wait, 0x4021e0 + 0x4f0 = 0x4026d0. + i = 0x4026d0 + 16 = 0x4026e0
    # Since i is 16..26, it corresponds to dat_4026e0[i - 16]
    for i in range(16, 27):
        result[i] = flag_bytes[i] ^ dat_4026e0[i - 16]
    return bytes(result[:26])

# Try our best candidate
for cand in candidates:
    print(f"Trying: {cand}")
    try:
        flag = try_derive_flag(cand)
        print(f"  Flag: {repr(flag)}")
        # Check if it looks like a valid flag
        if b'RS{' in flag or b'RITSEC{' in flag:
            print(f"\n  *** FOUND FLAG: {repr(flag)} ***")
    except Exception as e:
        import traceback
        traceback.print_exc()

# Also try: passphrase where bytes 0-7 vary
# Since bytes 0-7 don't affect verification, try common patterns
print("\n--- Trying various bytes 0-7 ---")
base = b"utinyroutes1701!"
for prefix in [b"zo21_par", b"yo21_par", b"zo21_par", b"1701_cap", 
               b"1701_mut", b"mutiny_r", b"captain_",
               b"RS{tiny_", b"RITSEC{_"]:
    if len(prefix) != 8:
        continue
    for mid in [b"rot_loot", b"rot_loox", b"ot_loot_"]:
        if len(mid) != 8:
            continue
        passphrase = prefix + mid + base
        if len(passphrase) != 32:
            continue
        try:
            flag = try_derive_flag(passphrase)
            flag_str = flag.decode('ascii', errors='replace')
            if 'RS{' in flag_str or 'RITSEC{' in flag_str:
                print(f"  Prefix={prefix} Mid={mid}: {flag_str}")
                print(f"  *** FOUND FLAG ***")
        except:
            pass

# Try more combinations of prefix bytes
print("\n--- Trying with bait prefix and various mid ---")
for mid in [b"rot_loot", b"ot_mutim", b"mutiny_r", b"_mutiny_", b"tiny_rou",
            b"ot_route", b"_looting", b"ot_loot!", b"ot_lootm"]:
    if len(mid) != 8:
        continue
    passphrase = b"zo21_par" + mid + base
    try:
        flag = try_derive_flag(passphrase)
        flag_str = flag.decode('ascii', errors='replace')
        print(f"  Mid={mid}: {flag_str}")
    except Exception as e:
        print(f"  Mid={mid}: Error: {e}")
