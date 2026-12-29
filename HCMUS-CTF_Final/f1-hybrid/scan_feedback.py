#!/usr/bin/env python3
# scan_feedback.py

MASK48 = (1 << 48) - 1
M = 23738715

def feedback_from_seed(seed_hex, idx):
    seed = bytes.fromhex(seed_hex)
    v = 0
    for bit in range(47):
        source_bit = idx + bit
        byte_idx = len(seed) - 1 - (source_bit // 8)
        bit_idx = source_bit % 8
        v |= ((seed[byte_idx] >> bit_idx) & 1) << bit
    return (1 << 47) | v

def mat_identity(n):
    return [1 << i for i in range(n)]

def mat_compose(B, A):
    out = []
    for row in B:
        m = 0
        r = row
        while r:
            lsb = r & -r
            j = lsb.bit_length() - 1
            m ^= A[j]
            r ^= lsb
        out.append(m)
    return out

def mat_pow(MAT, e):
    n = len(MAT)
    R = mat_identity(n)
    A = MAT
    while e:
        if e & 1:
            R = mat_compose(A, R)
        e >>= 1
        if e:
            A = mat_compose(A, A)
    return R

def gf2_rank(rows):
    basis = {}
    rank = 0
    for x in rows:
        y = x
        while y:
            b = y.bit_length() - 1
            if b in basis:
                y ^= basis[b]
            else:
                basis[b] = y
                rank += 1
                break
    return rank

def lfsr_matrix(feedback):
    # state'[0] = parity(state & feedback)
    rows = [feedback & MASK48]
    # state'[i] = state[i - 1]
    for i in range(1, 48):
        rows.append(1 << (i - 1))
    return rows

def find_good_index(seed_hex):
    I = mat_identity(48)
    best = None

    for idx in range(2048 - 47 + 1):
        fb = feedback_from_seed(seed_hex, idx)
        T = lfsr_matrix(fb)
        TM = mat_pow(T, M)

        # rank(T^M - I)
        r = gf2_rank([TM[i] ^ I[i] for i in range(48)])

        if best is None or r < best[0]:
            best = (r, idx, fb)
            print(f"[+] best rank={r}, idx={idx}, feedback={fb:#014x}")

        if r == 0:
            return best

    return best

if __name__ == "__main__":
    import sys

    seed_hex = input("seed hex after 🌱 = ").strip()
    r, idx, fb = find_good_index(seed_hex)

    print()
    if r == 0:
        print(f"[+] GOOD instance")
        print(f"[+] choose feedback_index = {idx}")
        print(f"[+] rank(T^23738715 - I) = {r}")
        print(f"[+] feedback = {fb:#014x}")
        sys.exit(0)

    print(f"[-] BAD instance, reconnect")
    print(f"[-] best rank = {r}")
    print(f"[-] best idx  = {idx}")
    print(f"[-] feedback  = {fb:#014x}")
    sys.exit(1)