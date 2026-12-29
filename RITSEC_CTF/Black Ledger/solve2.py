import struct, sys, os

M32 = 0xFFFFFFFF
def u32(x): return x & M32
def ROL(x, n):
    n &= 0x1f
    if n == 0: return x
    return u32((x << n) | (x >> (32 - n)))
def ROR(x, n): return ROL(x, 32 - (n & 0x1f))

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

sbox1 = list(read_mem(0x004010e0, 256))
sbox2 = list(read_mem(0x004011e0, 256))
feistel_keys_raw = read_mem(0x004013c0, 160)
feistel_K = struct.unpack('<40I', feistel_keys_raw)
feistel_params = list(read_mem(0x00401460, 100))
dat_402710 = read_mem(0x00402710, 16)

def sbox_sub(x, sbox):
    return (sbox[(x >> 16) & 0xff] << 16) | \
           (sbox[(x >> 8) & 0xff] << 8) | \
           (sbox[x & 0xff]) | \
           (sbox[(x >> 24) & 0xff] << 24)

def feistel_round(p1, p2, p3, p4, s1, s2):
    r0, r1, r2, r3, r4 = p4[0], p4[1], p4[2], p4[3], p4[4]
    v = sbox_sub(ROL(u32(p1 ^ p2), r0), s1)
    v1 = u32(v + p3)
    v = sbox_sub(u32(ROL(p2, r2) ^ v1 ^ ROL(v1, r1)), s2)
    v1 = u32(ROL(p3, r3) + v)
    return u32(ROL(v1, r4) ^ v1)

# The Feistel from Ghidra operates on uVar43, uVar33 (2 uint32s)
# Looking at the loop structure with extraout_x11 (counter 0..9):
# Each round: compute F(uVar43) and F(uVar33), XOR with opposite half, then swap
# 
# Based on Ghidra: the inner while(true) runs F1 on current uVar43, F2 on current uVar33
# After: uStack_e8 = F2 ^ something, then based on odd/even:
# - even rounds: uVar43 = F1_result (extraout_w9), uVar33 = F2_result (uStack_e8)
# - odd rounds: swap
#
# The actual Feistel is simpler than I thought. Let me try the classic approach:
# Each round: new_L = R, new_R = L ^ F(R)
# With two parallel Feistel channels

# Let me try: forward simulation with known input to verify

# From the VM result we know bytes 16-31 = "utinyroutes1701!"
# We need bytes 8-15. Let me try brute force approach instead.
# The input is 32 ASCII chars. Bytes 8-15 are 8 chars.
# The Feistel takes local_a0[2] and local_a0[3] = bytes 8-11 and 12-15 as uint32 LE

exp_f = struct.unpack('<4I', dat_402710)
print(f"Expected Feistel output: {[hex(x) for x in exp_f]}")

# Let me try: the passphrase is "zo21_parrot_loot_fake_way_out_xx" XOR'd with something
# Actually, looking at it again: first 8 bytes are "zo21_par", last 16 are "utinyroutes1701!"
# The bait string is "zo21_parrot_loot_fake_way_out_xx" 
# The real passphrase shares prefix "zo21_par" and has "utinyroutes1701!" at the end
# So bytes 8-15 differ: bait has "rot_loot", real has something else

# The hint: "tiny routes 1701" - could be a nautical theme
# Full passphrase might be: "zo21_par<8chars>utinyroutes1701!"
# Wait, bytes 0-7 might not be "zo21_par" - let me check

# Actually the first XOR check: input XOR bait must be NON-zero
# But bytes 0-7 go into the flag derivation (local_a0[0] and local_a0[1])
# They don't go through Feistel or VM - they're used directly in flag generation

# The Feistel takes bytes 8-15 only. And the Feistel output (local_f0, uStack_ec, uStack_e8, uStack_e4)
# is checked against DAT_00402710.

# Let me try to understand: what if bytes 8-15 = "rot_loot" (same as bait)?
# No, because then XOR at those positions would be 0, which combined with other zeros...
# Actually the XOR check is on ALL 32 bytes; if ALL match the bait, it fails. 
# If even 1 byte differs, the XOR check passes (non-zero).

# So bytes 8-15 COULD match the bait if other bytes differ. But the Feistel constrains them.

# Let me try a different Feistel structure. Maybe the round function is applied differently.
# Let me read the assembly more carefully at the Feistel loop.

# The Feistel output is: local_f0, uStack_ec, uStack_e8, uStack_e4
# From Ghidra line 308-309: local_f0 = uVar33, uStack_ec = uVar43
# Line 300: uStack_e4 = extraout_w9
# Line 285-287: uStack_e8 = F2(...) ^ extraout_w13

# So after the loop ends (at round 9):
# The final state is: 
#   local_f0 = last uVar33
#   uStack_ec = last uVar43  
#   uStack_e8 = F2 result from last round ^ something
#   uStack_e4 = F1 result from last round

# Looking at the check: DAT_00402710 is 16 bytes checked against (local_f0, uStack_ec, uStack_e8, uStack_e4)
# In little-endian: 
fe = struct.unpack('<4I', dat_402710)
# fe[0] = local_f0 = f67616486341b882 -> wait, it's 4 bytes: f6761648
# Actually uint32: fe[0] = 0x481676f6, fe[1] = 0x82b84163, fe[2] = 0xded34c59, fe[3] = 0x260b2a76

print(f"fe[0] (local_f0) = 0x{fe[0]:08x}")
print(f"fe[1] (uStack_ec) = 0x{fe[1]:08x}")
print(f"fe[2] (uStack_e8) = 0x{fe[2]:08x}")
print(f"fe[3] (uStack_e4) = 0x{fe[3]:08x}")

# For the Feistel, I think the structure is:
# - 10 rounds total (round counter = extraout_x11 from 0 to 9)
# - Each round computes two Feistel-like functions
# - The state is: uVar43 (L) and uVar33 (R) 
# - Based on the round being odd/even, the assignment order changes

# Let me try forward simulation with a test passphrase to understand the mapping
def feistel_forward(a0_2, a0_3):
    """Forward Feistel on input bytes 8-11 (a0_2) and 12-15 (a0_3)"""
    L = a0_2  # uVar43
    R = a0_3  # uVar33
    
    for rnd in range(10):
        k_off = rnd * 4
        p_off = rnd * 10
        
        F1 = feistel_round(L, feistel_K[k_off], feistel_K[k_off+2],
                           feistel_params[p_off:p_off+5], sbox1, sbox2)
        F2 = feistel_round(R, feistel_K[k_off+1], feistel_K[k_off+3],
                           feistel_params[p_off+5:p_off+10], sbox1, sbox2)
        
        # Classic Feistel: new_L = R, new_R = L ^ F(R)
        # But this is a two-sided Feistel
        # Let me try: L' = F1 ^ R, R' = F2 ^ L
        # Or: L' = R ^ F2, R' = L ^ F1
        
        # Actually looking at the Ghidra loop:
        # After computing F1 and F2:
        # If (extraout_x11 & 1) == 0 (even): 
        #   uVar43 = extraout_w9 (= F1 output), uVar33 = uStack_e8 (= F2 ^ something)
        # If (extraout_x11 & 1) == 1 (odd):
        #   if extraout_x11 == 9: break
        #   uVar43 = uStack_e8, uVar33 = extraout_w9
        
        # The key is: what are extraout_w9 and uStack_e8?
        # extraout_w9 seems to be one output, uStack_e8 the other
        # Both come from the F1/F2 computations that involve XOR with current L,R
        
        # From Ghidra more carefully:
        # FUN_00400f80(uVar43, *puVar35, puVar35[2], puVar32) -> sets some outputs
        # FUN_00400f80(uVar33, ...) -> sets uStack_e8
        # uStack_e8 ^= extraout_w13
        # extraout_w13 is a side output from the second F call
        
        # This is actually a more complex cipher than standard Feistel
        # The round function F itself returns a value AND has side effects (extraout registers)
        
        # Given the complexity of tracking all extraout registers, let me try
        # the simplest interpretation:
        new_L = L ^ F2  # or R ^ F1
        new_R = R ^ F1  # or L ^ F2
        
        # Alternate based on round parity as Ghidra suggests
        if rnd % 2 == 0:
            L, R = new_L, new_R
        else:
            L, R = new_R, new_L
    
    return L, R

# Try with bait string bytes 8-15 to see what output we get
bait_8_15 = b"rot_loot"
a0_2 = struct.unpack('<I', bait_8_15[:4])[0]
a0_3 = struct.unpack('<I', bait_8_15[4:])[0]
L, R = feistel_forward(a0_2, a0_3)
print(f"\nTest with bait 'rot_loot': L=0x{L:08x}, R=0x{R:08x}")

# Try simpler: L ^ F1, R ^ F2 without swapping
L, R = a0_2, a0_3
for rnd in range(10):
    k_off = rnd * 4
    p_off = rnd * 10
    F1 = feistel_round(L, feistel_K[k_off], feistel_K[k_off+2],
                       feistel_params[p_off:p_off+5], sbox1, sbox2)
    F2 = feistel_round(R, feistel_K[k_off+1], feistel_K[k_off+3],
                       feistel_params[p_off+5:p_off+10], sbox1, sbox2)
    L, R = u32(R ^ F1), u32(L ^ F2)
print(f"Simple cross-Feistel: L=0x{L:08x}, R=0x{R:08x}")

# Since this is ARM aarch64, maybe use QEMU to verify?
# For now, try brute force on 8 printable ASCII chars
# That's way too many (95^8 ≈ 6.6 * 10^15)

# Better approach: since bytes 8-15 are part of a passphrase with nautical theme
# and we know the bait is "zo21_parrot_loot_fake_way_out_xx"  
# The real passphrase has: <8>_<8>_utinyroutes1701!
# Wait, bytes 0-7 are first 8, bytes 8-15 are next 8, bytes 16-31 are "utinyroutes1701!"
# So it could be: "????????utinyroutes1701!"
# The bait: "zo21_parrot_loot_fake_way_out_xx"
# The real: "????????utinyroutes1701!"

# WAIT. Looking at the bait more carefully:
# "zo21_parrot_loot_fake_way_out_xx" has 32 characters
# Our passphrase ending is "utinyroutes1701!" (16 chars)
# So the full passphrase is: <first 16 chars> + "utinyroutes1701!"

# The challenge says "32-rune course" - maybe it's a specific known phrase
# "tiny routes 1701" could be pirate-themed (1701 = year?)
# Full passphrase hint: the bait is a "fake way out"

# Let me try: what if bytes 0-15 = "mutiny_routes_17" or similar?
# "mutinyroutes1701" -> that's the end 16 bytes reversed... no

# Actually wait: looking at bytes 16-31 = "utinyroutes1701!" 
# That looks like "u" + "tiny" + "routes" + "1701" + "!"
# Could it be part of: "m" + "utinyroutes1701!" = "mutinyroutes1701!"?
# So bytes 15 = 'm'?

# Let me check: if the passphrase is:
# "yo_ho_a_mutiny_rutinyroutes1701!" -> hmm
# What about: "1701_mutiny_routinyroutes1701!" 

# Actually maybe simpler: the full phrase might be
# "1701_tiny_routesutinyroutes1701!" no...

# Let me think about the flag derivation instead
# If we know bytes 16-31 and the expected outputs, we can derive the flag
# even without knowing bytes 0-15, IF we just forward-compute the flag generation

# From Ghidra: the flag is generated using:
# 1. local_c0/uStack_b8 = expected VM output from DAT_00402720
# 2. input[0:8] in the formula: local_c0[0:4] = input[0:4] ^ uVar33 ^ 0x5B36C144
#    etc. (lines 576-585)
# 3. Then various transformations produce the flag string

# Since the flag derivation uses input[0:7], we need those too.
# But maybe we can figure them out from context.

# The passphrase is "32 runes" - likely all printable ASCII
# With bytes 16-31 being ASCII, bytes 0-15 should also be ASCII

# Given the theme and bait "zo21_parrot_loot_fake_way_out_xx":
# The bait shares structure. Maybe the real one is:
# "yo21_parrot_loot" + "utinyroutes1701!" -> but that's 32! Let me check
test = "yo21_parrot_loot" + "utinyroutes1701!"
print(f"\nTest passphrase: '{test}' (len={len(test)})")

# Or: "zo21_parrot_lootutinyroutes1701!" - same first 16 but last 16 different
test2 = "zo21_parrot_loot" 
print(f"Bait first 16: '{test2}'")

# Hmm, maybe simpler. The passphrase could be:
# "zo21_mutiny_routinyroutes1701!" -> doesn't make sense

# Let me try yet another approach: use Z3 to constrain bytes 0-15
# such that: all bytes are printable ASCII, Feistel produces expected output

# Actually, let me first check if the Feistel is even needed for bytes 0-7
# Reading Ghidra again:
# uVar43 = local_a0[2]  -> bytes 8-11
# uVar33 = local_a0[3]  -> bytes 12-15
# These go through Feistel
# local_a0[0] and local_a0[1] (bytes 0-7) go ONLY into flag derivation, NOT Feistel/VM

# So bytes 0-7 are UNCONSTRAINED by the verification!
# They only affect the flag output string derivation.
# This means I need: (1) correct bytes 8-15 (from Feistel), (2) correct bytes 16-31 (from VM = done)
# Then bytes 0-7 are determined by what makes the flag output correct.

# BUT: The flag derivation formula uses bytes 0-7 and the Feistel output.
# Since we don't know what the flag should be (that's what we're finding),
# bytes 0-7 could be anything.

# WAIT - the verification check (lines 455-572) only checks:
# (a) Feistel output == DAT_00402710
# (b) VM output (regs 0-3 = local_c0/uStack_b8) == DAT_00402720
# (c) VM output (regs 4-7 = local_b0/uStack_a8) == DAT_00402730

# If all pass, the binary derives and prints the flag.
# Bytes 0-7 (local_a0[0:2]) are NOT checked by the verification!
# They only feed into the flag derivation.

# So the binary will accept ANY input where:
# - length == 32
# - bytes 8-15 produce correct Feistel output
# - bytes 16-31 produce correct VM output

# But the "correct" flag is generated using bytes 0-7 too.
# The challenge says "speak the true 32-rune course" → all 32 bytes matter.

# Since bytes 0-7 only affect the output flag string, and the flag format is
# presumably RS{...} or RITSEC{...}, we can try to find bytes 0-7 that produce
# a valid flag format.

# But first, we need to fix the Feistel. Let me try yet another approach.
# Use the original check.py's Feistel reversal but with corrected expected values.

# The check.py had these expected values which came from somewhere:
# X0_new = 0x260b2a76, X1_new = 0xded34c59, X2 = 0x82b84163, X3 = 0x481676f6
# These are exactly fe[3], fe[2], fe[1], fe[0] - i.e., reversed order!
# And check.py produced: part1_bytes = struct.pack('<IIII', X0, X1, X2, X3)

# The check.py already did the Feistel reversal! Let me see what it got.
# check.py output was "DwIsjD;i5utinyroutes1701!" 
# First 8 bytes = "DwIsjD;i" - but the output was wrong (not a valid flag)
# Though... "5" is at position 8 and "utinyroutes1701!" at 9-24... 
# Wait check.py output was bytes 0-15: "DwIsjD;i5" -> 9 bytes? No, 
# it packed X0,X1,X2,X3 as 16 bytes for "part1" (Feistel input = bytes 8-15)
# Then part2_bytes as regs[0..3] for VM input (bytes 16-31)
# So check.py's flag = part1_bytes(16) + part2_bytes(16) = 32 bytes
# But the flag output was only 25 chars "DwIsjD;i5utinyroutes1701!"

# Hmm, but that's the OUTPUT of the flag derivation, not the input passphrase!
# The check.py was trying to produce the FLAG directly, not the passphrase.

# OK so the real question is:
# Given the correct passphrase (any 32 bytes passing verification), 
# the binary computes and prints the flag.
# We need either: (a) find the full passphrase and emulate flag derivation, or
# (b) figure out the flag derivation from the constants.

# Since bytes 0-7 are unconstrained by verification, the challenge likely has
# a UNIQUE correct passphrase that produces a meaningful flag.
# The bait string hint suggests the first 16 bytes might be similar.

# Key insight: the XOR check just ensures input != bait.
# So IF bytes 8-15 differ from "rot_loot", the XOR check passes.
# Then the Feistel constrains bytes 8-15, and VM constrains 16-31.
# Let me try: what bytes 8-15 produce the expected Feistel output?

# Since I can't easily reverse the Feistel (complex round function with sboxes),
# maybe I should try a meet-in-the-middle or try common patterns.

# Given theme: "parrot", "loot", "mutiny", "routes", "1701", "captain's course"
# The passphrase could be: "zo21_parrot_lootutinyroutes1701!" (same first 16, different last 16)
# But that doesn't work because bait is exactly "zo21_parrot_loot_fake_way_out_xx"

# What if the passphrase is: "zo21_parrot_lootutinyroutes1701!" ?
# That's 32 chars. It differs from bait at bytes 16+, so XOR check passes.
# Let me test this Feistel with bytes 8-15 = "rot_loot"

a0_2 = struct.unpack('<I', b"rot_")[0]  # 0x5f746f72
a0_3 = struct.unpack('<I', b"loot")[0]  # 0x746f6f6c

# Try all reasonable Feistel topologies
print(f"\nTesting bytes 8-15 = 'rot_loot': a0_2=0x{a0_2:08x}, a0_3=0x{a0_3:08x}")

# Topology 1: Standard Feistel with cross
L, R = a0_2, a0_3
for rnd in range(10):
    k = rnd * 4; p = rnd * 10
    F1 = feistel_round(L, feistel_K[k], feistel_K[k+2], feistel_params[p:p+5], sbox1, sbox2)
    F2 = feistel_round(R, feistel_K[k+1], feistel_K[k+3], feistel_params[p+5:p+10], sbox1, sbox2)
    L, R = R ^ F1, L ^ F2
print(f"Topo1 (L=R^F1, R=L^F2): L={L:08x} R={R:08x}")

# Topology 2: Same side 
L, R = a0_2, a0_3
for rnd in range(10):
    k = rnd * 4; p = rnd * 10
    F1 = feistel_round(L, feistel_K[k], feistel_K[k+2], feistel_params[p:p+5], sbox1, sbox2)
    F2 = feistel_round(R, feistel_K[k+1], feistel_K[k+3], feistel_params[p+5:p+10], sbox1, sbox2)
    L, R = L ^ F1, R ^ F2
print(f"Topo2 (L=L^F1, R=R^F2): L={L:08x} R={R:08x}")

# Topology 3: Cross + full swap every round
L, R = a0_2, a0_3
for rnd in range(10):
    k = rnd * 4; p = rnd * 10
    F1 = feistel_round(L, feistel_K[k], feistel_K[k+2], feistel_params[p:p+5], sbox1, sbox2)
    F2 = feistel_round(R, feistel_K[k+1], feistel_K[k+3], feistel_params[p+5:p+10], sbox1, sbox2)
    newR = F1 ^ R
    newL = F2 ^ L
    L, R = newR, newL  # Full swap
print(f"Topo3 (swap): L={L:08x} R={R:08x}")

# Topology 4: F1 uses L, F2 uses F1 result, output depends
L, R = a0_2, a0_3
for rnd in range(10):
    k = rnd * 4; p = rnd * 10
    F1 = feistel_round(L, feistel_K[k], feistel_K[k+2], feistel_params[p:p+5], sbox1, sbox2)
    F2 = feistel_round(R, feistel_K[k+1], feistel_K[k+3], feistel_params[p+5:p+10], sbox1, sbox2)
    newL = F1
    newR = F2 ^ F1
    L, R = newL, newR
print(f"Topo4: L={L:08x} R={R:08x}")

# Topology 5: From check.py structure (4 state vars)
X0, X1, X2, X3 = 0, 0, a0_2, a0_3
for rnd in range(10):
    k = rnd * 4; p = rnd * 10
    F1 = feistel_round(X2, feistel_K[k], feistel_K[k+2], feistel_params[p:p+5], sbox1, sbox2)
    F2 = feistel_round(X3, feistel_K[k+1], feistel_K[k+3], feistel_params[p+5:p+10], sbox1, sbox2)
    newX0 = X0 ^ F1
    newX1 = X1 ^ F2
    X0, X1, X2, X3 = X2, X3, u32(newX0), u32(newX1)
print(f"Topo5 (4-var): X0={X0:08x} X1={X1:08x} X2={X2:08x} X3={X3:08x}")

# Topology 6: L=F1(uVar43), R=F2(uVar33)^F1_output
# Actually from the Ghidra code, the F output from F1 is used as input for the swap
# and the F2 output is XOR'd with something (extraout_w13 from F1)
# What if extraout_w13 is just F1's return value?
L, R = a0_2, a0_3
for rnd in range(10):
    k = rnd * 4; p = rnd * 10
    F1 = feistel_round(L, feistel_K[k], feistel_K[k+2], feistel_params[p:p+5], sbox1, sbox2)
    F2 = feistel_round(R, feistel_K[k+1], feistel_K[k+3], feistel_params[p+5:p+10], sbox1, sbox2)
    newR = u32(F2 ^ F1)  # uStack_e8 = F2 ^ extraout_w13, and w13 might be F1
    if rnd % 2 == 0:
        L, R = F1, newR
    elif rnd == 9:
        L, R = newR, F1  
    else:
        L, R = newR, F1
print(f"Topo6 (F1,F2^F1): L={L:08x} R={R:08x}")

# Compare with expected
print(f"\nExpected: fe[0]={fe[0]:08x} fe[1]={fe[1]:08x} fe[2]={fe[2]:08x} fe[3]={fe[3]:08x}")

# Try with "rot_loot" and see if any topology matches
# Also try reverse: what if the input bytes are reversed?
a0_2r = struct.unpack('>I', b"rot_")[0]
a0_3r = struct.unpack('>I', b"loot")[0]
print(f"\nBig-endian test: a0_2=0x{a0_2r:08x} a0_3=0x{a0_3r:08x}")

L, R = a0_2r, a0_3r
for rnd in range(10):
    k = rnd * 4; p = rnd * 10
    F1 = feistel_round(L, feistel_K[k], feistel_K[k+2], feistel_params[p:p+5], sbox1, sbox2)
    F2 = feistel_round(R, feistel_K[k+1], feistel_K[k+3], feistel_params[p+5:p+10], sbox1, sbox2)
    L, R = u32(R ^ F1), u32(L ^ F2)
print(f"BE Topo1: L={L:08x} R={R:08x}")
