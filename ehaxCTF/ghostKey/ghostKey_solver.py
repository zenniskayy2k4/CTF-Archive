#!/usr/bin/env python3
"""
ghostKey CTF Solver - ehaxCTF
"recover the key and flag"
nc chall.ehax.in 22222

Install: pip install z3-solver pycryptodome
Run:     python3 ghostKey_solver.py
"""

from z3 import *
import hashlib, struct
from Crypto.Cipher import AES

# ============================================================
# ALL Constants extracted from GDB
# ============================================================

TARGET_LFSR     = 0x4358   # x/2xb 0x58e1c4 → 0x58 0x43 → LE uint16
TARGET_NIBBLE   = bytes([0x08, 0x08, 0x04, 0x07])
TARGET_COL_SUMS = bytes([0x0c, 0x27, 0x08, 0x00, 0x37, 0x21, 0x32, 0x60])
TARGET_TAG      = bytes([0x6c, 0x75, 0x3a, 0x01, 0x7e, 0x2f, 0x34, 0x00])
FLAG_PREFIX     = b"crackme{"   # x/8xb 0x58e210

ENCRYPTED_FLAG = bytes([
    0x00,0x37,0xa8,0x85,0x8c,0x84,0xfd,0x73,
    0x23,0x3e,0xe9,0x35,0x71,0xd8,0x2b,0xde,
    0x4f,0x18,0x46,0xe8,0x12,0x41,0xaf,0x6d,
    0xf9,0x5e,0xd4,0xbd,0x15,0x6a,0x89,0x99,
])

# AES standard S-box (verified from GDB 0x58ee40)
SBOX = bytes([
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
])

# main.pairs: 12 structs at 0x58f3a0, each 24 bytes: a(int64)+b(int64)+mod(u8)+res(u8)+pad(6)
# (input[a] + input[b]) % mod == res
PAIRS = [
    ( 0, 31, 0x7f, 0x68),  # (0+31) % 127 = 104
    ( 3, 28, 0x83, 0x11),  # (3+28) % 131 = 17
    ( 7, 24, 0x71, 0x35),  # (7+24) % 113 = 53
    (11, 20, 0x6d, 0x3a),  # (11+20) % 109 = 58
    ( 1, 15, 0x67, 0x34),  # (1+15) % 103 = 52
    ( 5, 27, 0x61, 0x58),  # (5+27) % 97  = 88
    ( 9, 22, 0x6b, 0x14),  # (9+22) % 107 = 20
    (13, 18, 0x65, 0x40),  # (13+18) % 101 = 64
    ( 2, 29, 0x7f, 0x51),  # (2+29) % 127 = 81
    ( 6, 25, 0x83, 0x76),  # (6+25) % 131 = 118
    (10, 21, 0x71, 0x28),  # (10+21) % 113 = 40
    (14, 17, 0x6d, 0x53),  # (14+17) % 109 = 83
]

# ============================================================
# Z3 Solver
# ============================================================

def solve_z3():
    s = Solver()
    inp = [BitVec(f'b{i}', 8) for i in range(32)]

    # ---- func1: len == 32 (implicit via 32 vars) ----

    # ---- func2: printable ASCII [0x20, 0x7e] ----
    for b in inp:
        s.add(UGE(b, 0x20))
        s.add(ULE(b, 0x7e))

    # ---- func3: CRC16/LFSR, poly=0xB400, init=0xACE1 ----
    reg = BitVecVal(0xace1, 16)
    for i in range(32):
        byt = ZeroExt(8, inp[i])
        for _ in range(8):
            bit = (byt ^ reg) & 1
            reg = If(bit != 0,
                     LShR(reg, 1) ^ BitVecVal(0xb400, 16),
                     LShR(reg, 1))
            byt = LShR(byt, 1)
    s.add(reg == TARGET_LFSR)

    # ---- func4: nibble XOR per 8-byte chunk ----
    for chunk in range(4):
        acc = BitVecVal(0, 8)
        for j in range(8):
            b = inp[chunk * 8 + j]
            acc = acc ^ (b & 0xf) ^ LShR(b, 4)
        s.add(acc == TARGET_NIBBLE[chunk])

    # ---- func5: column sums mod 97 ----
    for col in range(8):
        total = ZeroExt(8, inp[col])
        for row in range(1, 4):
            total = total + ZeroExt(8, inp[col + row * 8])
        s.add(URem(total, 97) == TARGET_COL_SUMS[col])

    # ---- func6: pair constraints ----
    for (a, b, mod, res) in PAIRS:
        s.add(URem(ZeroExt(8, inp[a]) + ZeroExt(8, inp[b]), mod) == res)

    # ---- func7: sbox[inp[0,2,4,...,30]] XOR == 0x66 ----
    sbox_z3 = Array('sbox', BitVecSort(8), BitVecSort(8))
    for k in range(256):
        sbox_z3 = Store(sbox_z3, k, SBOX[k])
    acc7 = BitVecVal(0, 8)
    for i in range(0, 32, 2):
        acc7 = acc7 ^ Select(sbox_z3, inp[i])
    s.add(acc7 == 0x66)

    # ---- func8/tagCheck: XOR each 4-byte group ----
    for g in range(8):
        tag = inp[g*4] ^ inp[g*4+1] ^ inp[g*4+2] ^ inp[g*4+3]
        s.add(tag == TARGET_TAG[g])

    print("[*] Z3 solving (may take 1-5 min)...")
    result = s.check()
    if result == sat:
        model = s.model()
        return bytes([model[inp[i]].as_long() for i in range(32)])
    else:
        print("[-] Z3 returned UNSAT – check constants")
        return None

# ============================================================
# Pure Python brute-force solver (backup, no z3 needed)
# Uses constraint propagation to enumerate valid candidates
# ============================================================

def verify_all(inp_bytes):
    """Verify all 8 checks on a 32-byte candidate."""
    assert len(inp_bytes) == 32

    # func2: printable
    if not all(0x20 <= b <= 0x7e for b in inp_bytes):
        return False, "printable"

    # func3: LFSR
    reg = 0xace1
    for byte in inp_bytes:
        for _ in range(8):
            bit = (byte ^ reg) & 1
            reg >>= 1
            byte >>= 1
            if bit:
                reg ^= 0xb400
    if reg != TARGET_LFSR:
        return False, f"LFSR {reg:#06x} != {TARGET_LFSR:#06x}"

    # func4: nibble XOR
    for chunk in range(4):
        acc = 0
        for j in range(8):
            b = inp_bytes[chunk*8+j]
            acc ^= (b & 0xf) ^ (b >> 4)
        if acc != TARGET_NIBBLE[chunk]:
            return False, f"nibble chunk {chunk}"

    # func5: col sums
    for col in range(8):
        total = sum(inp_bytes[col + row*8] for row in range(4))
        if total % 97 != TARGET_COL_SUMS[col]:
            return False, f"colsum {col}"

    # func6: pairs
    for (a, b, mod, res) in PAIRS:
        if (inp_bytes[a] + inp_bytes[b]) % mod != res:
            return False, f"pair ({a},{b})"

    # func7: sbox XOR
    acc7 = 0
    for i in range(0, 32, 2):
        acc7 ^= SBOX[inp_bytes[i]]
    if acc7 != 0x66:
        return False, f"sbox xor {acc7:#04x}"

    # func8: tag check
    for g in range(8):
        tag = inp_bytes[g*4] ^ inp_bytes[g*4+1] ^ inp_bytes[g*4+2] ^ inp_bytes[g*4+3]
        if tag != TARGET_TAG[g]:
            return False, f"tag group {g}"

    return True, "ALL PASS"


def solve_python():
    """
    Constraint-propagation solver without Z3.
    
    Key insight: all 12 pairs cover positions:
      0,1,2,3,5,6,7,9,10,11,13,14,15,17,18,20,21,22,24,25,27,28,29,31
    The remaining 8 positions (4,8,12,16,19,23,26,30) are derived from
    tag constraints + col sum constraints.
    
    Once all 12 pairs are chosen, all 32 bytes are determined.
    """
    from itertools import product

    print("[*] Precomputing valid pair options...")
    pair_opts = []
    for (a, b, mod, res) in PAIRS:
        opts = []
        for av in range(0x20, 0x7f):
            bv = (res - av) % mod
            if 0x20 <= bv <= 0x7e:
                opts.append((av, bv))
        pair_opts.append(opts)
        print(f"    pair ({a:2d},{b:2d}) mod {mod:3d}={res:3d}: {len(opts)} options")

    # Map pair index → which position in input it sets
    # pair_opts[i] = [(val_for_PAIRS[i][0], val_for_PAIRS[i][1]), ...]
    # PAIRS[i] = (a, b, mod, res)

    def derive_all(pair_vals):
        """
        Given 12 (a_val, b_val) for each pair, derive all 32 bytes.
        Returns None if any derived value is out of printable range.
        """
        inp = [None] * 32
        # Fill from pairs
        for i, ((a, b, mod, res), (av, bv)) in enumerate(zip(PAIRS, pair_vals)):
            inp[a] = av
            inp[b] = bv

        # Derive from tag groups (one unknown per group):
        # G0:{0,1,2,3}=0x6c, G1:{4,5,6,7}=0x75, G2:{8,9,10,11}=0x3a,
        # G3:{12,13,14,15}=0x01, G4:{16,17,18,19}=0x7e, G5:{20,21,22,23}=0x2f,
        # G6:{24,25,26,27}=0x34, G7:{28,29,30,31}=0x00
        tag_groups = [
            ([0,1,2,3],       TARGET_TAG[0]),
            ([4,5,6,7],       TARGET_TAG[1]),
            ([8,9,10,11],     TARGET_TAG[2]),
            ([12,13,14,15],   TARGET_TAG[3]),
            ([16,17,18,19],   TARGET_TAG[4]),
            ([20,21,22,23],   TARGET_TAG[5]),
            ([24,25,26,27],   TARGET_TAG[6]),
            ([28,29,30,31],   TARGET_TAG[7]),
        ]
        for positions, target in tag_groups:
            unknowns = [p for p in positions if inp[p] is None]
            if len(unknowns) == 1:
                known_xor = 0
                for p in positions:
                    if inp[p] is not None:
                        known_xor ^= inp[p]
                val = target ^ known_xor
                if not (0x20 <= val <= 0x7e):
                    return None
                inp[unknowns[0]] = val
            elif len(unknowns) == 0:
                # Check
                xor_val = 0
                for p in positions:
                    xor_val ^= inp[p]
                if xor_val != target:
                    return None

        # After tag derivation, check col sums for remaining unknowns
        col_sum_targets = TARGET_COL_SUMS
        for col in range(8):
            positions = [col, col+8, col+16, col+24]
            unknowns = [p for p in positions if inp[p] is None]
            if len(unknowns) == 1:
                known_sum = sum(inp[p] for p in positions if inp[p] is not None)
                # Need: (known_sum + val) % 97 = target → val = (target - known_sum) % 97
                val_mod = (col_sum_targets[col] - known_sum % 97) % 97
                # val_mod in [0,96], need val in [0x20, 0x7e]
                # Try val = val_mod, val_mod+97, val_mod+194, val_mod+291
                found = None
                for k in range(4):
                    candidate = val_mod + k*97
                    if 0x20 <= candidate <= 0x7e:
                        found = candidate
                        break
                if found is None:
                    return None
                inp[unknowns[0]] = found
            elif len(unknowns) == 0:
                total = sum(inp[p] for p in positions)
                if total % 97 != col_sum_targets[col]:
                    return None

        # Run tag derivation a second time in case col sum filled new positions
        for positions, target in tag_groups:
            unknowns = [p for p in positions if inp[p] is None]
            if len(unknowns) == 1:
                known_xor = 0
                for p in positions:
                    if inp[p] is not None:
                        known_xor ^= inp[p]
                val = target ^ known_xor
                if not (0x20 <= val <= 0x7e):
                    return None
                inp[unknowns[0]] = val

        # Check all are filled
        if None in inp:
            return None  # incomplete

        return bytes(inp)

    print("\n[*] Enumerating pair combinations with constraint propagation...")
    count = 0
    solutions = []

    # Recursive backtracking with early pruning
    def backtrack(pair_idx, pair_vals):
        nonlocal count
        if pair_idx == 12:
            # All pairs chosen, derive and verify
            result = derive_all(pair_vals)
            if result is None:
                return
            ok, reason = verify_all(result)
            if ok:
                solutions.append(result)
                print(f"\n[+] FOUND: {result!r}")
                print(f"[+] Key  : {result.decode('latin-1')}")
            return

        a, b, mod, res = PAIRS[pair_idx]
        for av, bv in pair_opts[pair_idx]:
            pair_vals.append((av, bv))

            # Quick partial validity check using known constraints
            # (just check current pairs for col constraints that are fully determined)
            # This is a simplified check; full check is in derive_all
            ok = True

            # Check pair constraints already set
            partial = [None] * 32
            for i, ((pa, pb, pm, pr), (pav, pbv)) in enumerate(zip(PAIRS[:pair_idx+1], pair_vals)):
                partial[pa] = pav
                partial[pb] = pbv

            # Check col sums for fully determined cols
            for col in range(8):
                positions = [col, col+8, col+16, col+24]
                vals = [partial[p] for p in positions if partial[p] is not None]
                if len(vals) == 4:
                    if sum(vals) % 97 != TARGET_COL_SUMS[col]:
                        ok = False
                        break

            if ok:
                count += 1
                if count % 500000 == 0:
                    print(f"    [~] {count/1e6:.1f}M combos checked, {len(solutions)} solutions...")
                backtrack(pair_idx + 1, pair_vals)

            pair_vals.pop()

    backtrack(0, [])

    if solutions:
        return solutions[0]
    else:
        print("[-] No solution found via Python solver")
        return None


# ============================================================
# AES Decrypt
# ============================================================

def aes_check(candidate):
    key = hashlib.sha256(candidate[:16]).digest()   # 32 bytes
    iv  = hashlib.md5(candidate[16:]).digest()       # 16 bytes
    print(f"\n[*] AES-256-CBC decrypt:")
    print(f"    key (sha256 of key[:16]): {key.hex()}")
    print(f"    iv  (md5   of key[16:]): {iv.hex()}")
    try:
        cipher = AES.new(key, AES.MODE_CBC, iv)
    except Exception:
        # fallback to cryptography library
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        cipher_obj = Cipher(algorithms.AES(key), modes.CBC(iv))
        dec = cipher_obj.decryptor()
        pt = dec.update(ENCRYPTED_FLAG) + dec.finalize()
        print(f"    plaintext: {pt!r}")
        if pt[:8] == FLAG_PREFIX:
            print(f"\n[+] FLAG: {pt.decode('latin-1', errors='replace').rstrip(chr(0))}")
        return

    pt = cipher.decrypt(ENCRYPTED_FLAG)
    print(f"    plaintext: {pt!r}")
    if pt[:8] == FLAG_PREFIX:
        print(f"\n[+] FLAG: {pt.decode('latin-1', errors='replace').rstrip(chr(0))}")
    else:
        print(f"[-] Prefix mismatch: got {pt[:8]!r}, expected {FLAG_PREFIX!r}")


# ============================================================
# Main
# ============================================================

if __name__ == "__main__":
    candidate = None

    # Try Z3 first
    try:
        from z3 import *
        print("[*] Using Z3 solver")
        candidate = solve_z3()
    except ImportError:
        print("[!] z3 not found → using pure Python solver")
        print("[!] (install with: pip install z3-solver)")
        candidate = solve_python()

    if candidate:
        print(f"\n[+] KEY (32 bytes): {candidate!r}")
        print(f"[+] KEY (string)  : {candidate.decode('latin-1')}")

        ok, reason = verify_all(candidate)
        print(f"[*] Verification: {reason}")

        aes_check(candidate)

        print(f"\n[*] Send to server:")
        print(f"    nc chall.ehax.in 22222")
        print(f"    > {candidate.decode('latin-1')}")
