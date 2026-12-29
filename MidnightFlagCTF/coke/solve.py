import json
import hashlib
from Crypto.Cipher import AES

# Định nghĩa trường GF(2^64) giống trên server
MOD_POLY = (1 << 64) | (1 << 61) | (1 << 34) | (1 << 9) | 1
MASK64 = (1 << 64) - 1

def gf_reduce(a):
    while a.bit_length() > 64:
        shift = a.bit_length() - 65
        a ^= MOD_POLY << shift
    return a & MASK64

def gf_mul(a, b):
    res = 0
    aa = a; bb = b
    while bb:
        if bb & 1: res ^= aa
        bb >>= 1; aa <<= 1
    return gf_reduce(res)

def gf_square(a):
    return gf_mul(a, a)

def gf_frob(a, pow_=1):
    for _ in range(pow_): a = gf_square(a)
    return a

def gf_inv(a):
    if a == 0: raise ZeroDivisionError
    u, v = a, MOD_POLY
    g1, g2 = 1, 0
    while u != 1:
        j = (u.bit_length() - 1) - (v.bit_length() - 1)
        if j < 0:
            u, v = v, u
            g1, g2 = g2, g1
            j = -j
        u ^= v << j; g1 ^= g2 << j
    return gf_reduce(g1)

def gf_mat_nullspace(M):
    M = [row[:] for row in M]
    nrows = len(M); ncols = len(M[0])
    pivots =[]; r = 0
    for c in range(ncols):
        piv = None
        for i in range(r, nrows):
            if M[i][c] != 0:
                piv = i; break
        if piv is None: continue
        M[r], M[piv] = M[piv], M[r]
        inv = gf_inv(M[r][c])
        for j in range(c, ncols): M[r][j] = gf_mul(M[r][j], inv)
        for i in range(nrows):
            if i != r and M[i][c] != 0:
                factor = M[i][c]
                for j in range(c, ncols): M[i][j] ^= gf_mul(factor, M[r][j])
        pivots.append(c); r += 1
        if r == nrows: break
            
    free_cols = [c for c in range(ncols) if c not in pivots]
    nullspace =[]
    for f in free_cols:
        vec = [0] * ncols
        vec[f] = 1
        for i, p in enumerate(pivots): vec[p] = M[i][f]
        nullspace.append(vec)
    return nullspace

def gf_solve(A, b):
    M = [row[:] + [val] for row, val in zip(A, b)]
    nrows = len(M); ncols = len(M[0]) - 1
    r = 0; pivots =[]
    for c in range(ncols):
        piv = None
        for i in range(r, nrows):
            if M[i][c] != 0:
                piv = i; break
        if piv is None: continue
        M[r], M[piv] = M[piv], M[r]
        inv = gf_inv(M[r][c])
        for j in range(c, ncols + 1): M[r][j] = gf_mul(M[r][j], inv)
        for i in range(nrows):
            if i != r and M[i][c] != 0:
                factor = M[i][c]
                for j in range(c, ncols + 1): M[i][j] ^= gf_mul(factor, M[r][j])
        pivots.append(c); r += 1

    x =[0] * ncols
    for i, p in enumerate(pivots): x[p] = M[i][-1]
    return x

def gf2_left_nullspace_bitset(M):
    MT = [[M[i][j] for i in range(len(M))] for j in range(len(M[0]))]
    nrows = len(MT); ncols = len(MT[0])
    M_int =[]
    for i in range(nrows):
        val = 0
        for j in range(ncols):
            if MT[i][j]: val |= (1 << j)
        M_int.append(val)
        
    pivots =[]; r = 0
    for c in range(ncols):
        piv = None
        for i in range(r, nrows):
            if (M_int[i] >> c) & 1:
                piv = i; break
        if piv is None: continue
        M_int[r], M_int[piv] = M_int[piv], M_int[r]
        for i in range(nrows):
            if i != r and ((M_int[i] >> c) & 1): M_int[i] ^= M_int[r]
        pivots.append(c); r += 1
        
    free_cols = [c for c in range(ncols) if c not in pivots]
    nullspace = []
    for f in free_cols:
        vec = [0] * ncols
        vec[f] = 1
        for i, p in enumerate(pivots):
            if (M_int[i] >> f) & 1: vec[p] = 1
        nullspace.append(vec)
    return nullspace

def gf2_solve_bitset(A, b):
    nrows = len(A); ncols = len(A[0])
    M =[]
    for i in range(nrows):
        val = 0
        for j in range(ncols):
            if A[i][j]: val |= (1 << j)
        if b[i]: val |= (1 << ncols)
        M.append(val)
        
    pivots =[]; r = 0
    for c in range(ncols):
        piv = None
        for i in range(r, nrows):
            if (M[i] >> c) & 1:
                piv = i; break
        if piv is None: continue
        M[r], M[piv] = M[piv], M[r]
        for i in range(nrows):
            if i != r and ((M[i] >> c) & 1): M[i] ^= M[r]
        pivots.append(c); r += 1
        
    x = [0] * ncols
    for i, p in enumerate(pivots):
        if (M[i] >> ncols) & 1: x[p] = 1
    return x

def solve(chall_data):
    y =[int(val, 16) for val in chall_data["cipher"]["y"]]
    Gpub = [[int(val, 16) for val in row] for row in chall_data["Gpub"]]
    
    # 1. Tính toán Gpub_8 (Stacked block shifts)
    Gpub_v =[]
    for i in range(9):
        for row in Gpub:
            Gpub_v.append([gf_frob(val, i) for val in row])
            
    # 2. Tìm không gian kernel
    print("[*] Computing right kernel of Gpub_8...")
    nullspace = gf_mat_nullspace(Gpub_v)
    print(f"[+] Nullspace dimension: {len(nullspace)} (expected 8)")
    
    # 3. Tạo hệ phương trình để giải hệ số của đa thức span lỗi
    M_sys, rhs = [], []
    for h in nullspace:
        row =[]
        for i in range(8):
            S_i = 0
            for k in range(48): S_i ^= gf_mul(gf_frob(y[k], i), h[k])
            row.append(S_i)
        M_sys.append(row)
        
        S_8 = 0
        for k in range(48): S_8 ^= gf_mul(gf_frob(y[k], 8), h[k])
        rhs.append(S_8)
        
    Lambda = gf_solve(M_sys, rhs)
    
    # 4. Tìm các vector basis (nghiệm của Error Span Polynomial trên GF(2^64))
    print("[*] Extracting error bases over GF(2)...")
    E_matrix =[]
    for j in range(64):
        b_j = 1 << j
        val = gf_frob(b_j, 8)
        for i in range(8): val ^= gf_mul(Lambda[i], gf_frob(b_j, i))
        bits =[(val >> k) & 1 for k in range(64)]
        E_matrix.append(bits)
        
    ns = gf2_left_nullspace_bitset(E_matrix)
    roots = [sum((vec[j] << j) for j in range(64)) for vec in ns]
    
    # 5. Thiết lập hệ GF(2) để khôi phục plaintext gốc
    print("[*] Uncovering plaintext over bits...")
    A_mat = [[0] * 1408 for _ in range(3072)]
    b_vec = [0] * 3072
    
    for k in range(48):
        for b in range(64): b_vec[k * 64 + b] = (y[k] >> b) & 1
            
        for i in range(16):
            G_ik = Gpub[i][k]
            for l in range(64):
                val = gf_mul(1 << l, G_ik)
                var_idx = i * 64 + l
                for b in range(64):
                    if (val >> b) & 1: A_mat[k * 64 + b][var_idx] ^= 1
                        
        for j in range(8):
            beta_j = roots[j]
            var_idx = 1024 + k * 8 + j
            for b in range(64):
                if (beta_j >> b) & 1: A_mat[k * 64 + b][var_idx] ^= 1
                    
    x = gf2_solve_bitset(A_mat, b_vec)
    
    # 6. Decrypt qua AES-GCM
    m = [0] * 16
    for i in range(16):
        val = 0
        for l in range(64):
            if x[i * 64 + l]: val |= (1 << l)
        m[i] = val
        
    key = hashlib.sha256(b"".join(int.to_bytes(v, 8, "little") for v in m)).digest()
    nonce = bytes.fromhex(chall_data["cipher"]["aes"]["nonce"])
    ct = bytes.fromhex(chall_data["cipher"]["aes"]["ct"])
    tag = bytes.fromhex(chall_data["cipher"]["aes"]["tag"])
    
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    flag = cipher.decrypt_and_verify(ct, tag)
    print("\n[+] Flag:", flag.decode())

if __name__ == "__main__":
    import pwn # pip install pwntools

    HOST, PORT = "dyn-03.midnightflag.fr", 10805
    io = pwn.remote(HOST, PORT)
    data = io.recvline().decode()
    chall = json.loads(data)
    io.close()
    
    solve(chall)