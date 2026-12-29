#!/usr/bin/env python3
"""
══════════════════════════════════════════════════════════
  CTF Solve: "Lightweight" — Reduced-Round ASCON (4 rounds)
  nc lightweight.challs.srdnlen.it 1338
══════════════════════════════════════════════════════════

CÀI ĐẶT (chạy 1 lần):
    pip install z3-solver pwntools

NGUYÊN LÝ TẤN CÔNG (Algebraic / SMT Attack):
─────────────────────────────────────────────
State ban đầu: [IV, key[0], key[1], nonce[0], nonce[1]]
  • IV, nonce[0], nonce[1] — ĐÃ BIẾT (server trả về nonce, IV cố định)
  • key[0], key[1]         — CẦN TÌM (128 bits unknown)

Sau 4 rounds ASCON permutation → output state[0], state[1]
  → 128-bit output constraints cho 128-bit unknowns
  → Dùng Z3 SMT solver model toàn bộ mạch với k0, k1 symbolic BitVec(64)
  → Z3 tìm k0, k1 thoả mãn phương trình

Algebraic degree qua từng round:
  Round 0: degree 2  (chỉ 1 AND có cả 2 operands là key-dependent)
  Round 1: degree 4
  Round 2: degree 8
  Round 3: degree 16
"""

from z3 import *

# ─── Constants từ server.c ───
IV = 0x7372646e6c656e21
RC = [
    0x0000000000000073, 0x0000000000000072,
    0x0000000000000064, 0x000000000000006e,
    0x000000000000006c, 0x0000000000000065,
    0x000000000000006e, 0x0000000000000032,
    0x0000000000000030, 0x0000000000000032,
    0x0000000000000036, 0x0000000000000021,
]
NROUNDS = 4

# ─── Reference Python ASCON (để verify kết quả) ───
def rrot64(x, n):
    return ((x >> n) | (x << (64 - n))) & 0xFFFFFFFFFFFFFFFF

def ascon_ref(key0, key1, n0, n1):
    x = [IV, key0, key1, n0, n1]
    for r in range(NROUNDS):
        x[2] ^= RC[r]
        x[0] ^= x[4]; x[2] ^= x[1]; x[4] ^= x[3]
        t = [x[i] ^ ((~x[(i+1)%5] & 0xFFFFFFFFFFFFFFFF) & x[(i+2)%5]) for i in range(5)]
        x = list(t)
        x[1] ^= x[0]; x[3] ^= x[2]; x[0] ^= x[4]
        x[2] = ~x[2] & 0xFFFFFFFFFFFFFFFF
        x[0] ^= rrot64(x[0],19) ^ rrot64(x[0],28)
        x[1] ^= rrot64(x[1],61) ^ rrot64(x[1],39)
        x[2] ^= rrot64(x[2], 1) ^ rrot64(x[2], 6)
        x[3] ^= rrot64(x[3],10) ^ rrot64(x[3],17)
        x[4] ^= rrot64(x[4], 7) ^ rrot64(x[4],41)
    return x[0], x[1]

# ─── Symbolic Z3 ASCON ───
def z3_perm(state, r):
    x = list(state)
    x[2] = x[2] ^ RC[r]
    x[0]=x[0]^x[4]; x[2]=x[2]^x[1]; x[4]=x[4]^x[3]
    t = [x[i] ^ (~x[(i+1)%5] & x[(i+2)%5]) for i in range(5)]
    x = list(t)
    x[1]=x[1]^x[0]; x[3]=x[3]^x[2]; x[0]=x[0]^x[4]; x[2]=~x[2]
    x[0] = x[0]^RotateRight(x[0],19)^RotateRight(x[0],28)
    x[1] = x[1]^RotateRight(x[1],61)^RotateRight(x[1],39)
    x[2] = x[2]^RotateRight(x[2], 1)^RotateRight(x[2], 6)
    x[3] = x[3]^RotateRight(x[3],10)^RotateRight(x[3],17)
    x[4] = x[4]^RotateRight(x[4], 7)^RotateRight(x[4],41)
    return x

def z3_ascon(k0_sym, k1_sym, n0, n1):
    state = [BitVecVal(IV,64), k0_sym, k1_sym,
             BitVecVal(n0,64), BitVecVal(n1,64)]
    for r in range(NROUNDS):
        state = z3_perm(state, r)
    return state[0], state[1]

# ─── Key Recovery ───
def recover_key(observations):
    """
    observations: list of (n0, n1, out0, out1)
    Trả về (k0, k1) nếu tìm được, None nếu không.
    """
    k0 = BitVec('k0', 64)
    k1 = BitVec('k1', 64)
    solver = Solver()
    for n0, n1, out0, out1 in observations:
        s0, s1 = z3_ascon(k0, k1, n0, n1)
        solver.add(s0 == BitVecVal(out0, 64))
        solver.add(s1 == BitVecVal(out1, 64))
    print(f"[*] Z3 solving với {len(observations)} observation(s)...")
    print("    (thường mất 30s - 5 phút, hãy kiên nhẫn...)")
    result = solver.check()
    if result == sat:
        m = solver.model()
        return m[k0].as_long(), m[k1].as_long()
    print(f"[-] Z3 returned: {result}")
    return None

# ─── Main exploit ───
def exploit():
    from pwn import remote
    HOST = 'lightweight.challs.srdnlen.it'
    PORT = 1338
    print(f"[*] Connecting {HOST}:{PORT}")
    io = remote(HOST, PORT)
    observations = []

    for diff0, diff1 in [(1, 0), (0, 1)]:
        io.sendline(f'{diff0:016x}{diff1:016x}'.encode())
        nonce_line = io.recvline().strip().decode()
        out_line1  = io.recvline().strip().decode()
        out_line2  = io.recvline().strip().decode()
        n0  = int(nonce_line[:16], 16);  n1  = int(nonce_line[16:], 16)
        o0  = int(out_line1[:16], 16);   o1  = int(out_line1[16:], 16)
        o0b = int(out_line2[:16], 16);   o1b = int(out_line2[16:], 16)
        observations.append((n0,        n1,        o0,  o1))
        observations.append((n0^diff0,  n1^diff1,  o0b, o1b))
        print(f"[+] Query diff=({diff0},{diff1}): nonce={n0:016x}{n1:016x}")

    # Kết thúc vòng lặp
    io.sendline(b'0000000000000000' + b'0000000000000000')

    # Giải key — thử với 2 obs đầu, nếu không được dùng cả 4
    result = recover_key(observations[:2])
    if result is None:
        result = recover_key(observations)

    if result is None:
        print("[-] Không giải được key!")
        io.close()
        return

    k0, k1 = result
    print(f"[+] Key: k0={k0:016x}  k1={k1:016x}")

    # Verify locally
    all_ok = True
    for n0, n1, exp0, exp1 in observations:
        got0, got1 = ascon_ref(k0, k1, n0, n1)
        if got0 != exp0 or got1 != exp1:
            all_ok = False
            print(f"[-] Verify FAIL cho nonce {n0:016x}{n1:016x}")
    if all_ok:
        print("[+] Verify OK!")

    # Gửi key
    io.sendline(f'{k0:016x}{k1:016x}'.encode())
    print(io.recvall(timeout=5).decode())
    io.close()


if __name__ == '__main__':
    exploit()