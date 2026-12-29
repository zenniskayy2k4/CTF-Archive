import json
import hashlib
from functools import lru_cache
from typing import List, Sequence, Callable
import numpy as np
import pwn

# --- Tham số cố định từ server ---
N = 512
Q = 12289

LAYOUT_SEED = b"pqchat.layout.v7.reduction-chain"
MASK_H_SEED = b"pqchat.mask-h.v7.reduction-chain"
MASK_G_SEED = b"pqchat.mask-g.v7.reduction-chain"

# ==========================================
# CÁC HÀM TIỆN ÍCH TỪ SERVER.PY
# ==========================================
def unpack_poly14(buf: bytes, n: int, q: int) -> List[int]:
    acc = 0; bits = 0; out =[]; idx = 0
    for _ in range(n):
        while bits < 14:
            acc |= buf[idx] << bits
            bits += 8; idx += 1
        v = acc & ((1 << 14) - 1)
        acc >>= 14; bits -= 14
        out.append(int(v % q))
    return out

@lru_cache(maxsize=None)
def _prime_factors(m: int) -> tuple[int, ...]:
    if m <= 1: return ()
    n = m; out =[]; d = 2
    while d * d <= n:
        if n % d == 0:
            out.append(d)
            while n % d == 0: n //= d
        d += 1
    if n > 1: out.append(n)
    return tuple(out)

@lru_cache(maxsize=None)
def primitive_root(q: int) -> int:
    factors = _prime_factors(q - 1)
    for g in range(2, q):
        if all(pow(g, (q - 1) // p, q) != 1 for p in factors):
            return g
    raise ValueError()

@lru_cache(maxsize=None)
def negacyclic_root(n: int, q: int) -> int:
    return pow(primitive_root(q), (q - 1) // (2 * n), q)

@lru_cache(maxsize=None)
def negacyclic_roots(n: int, q: int) -> tuple[int, ...]:
    zeta = negacyclic_root(n, q)
    return tuple(pow(zeta, 2 * j + 1, q) for j in range(n))

@lru_cache(maxsize=None)
def negacyclic_eval_matrices(n: int, q: int) -> tuple[np.ndarray, np.ndarray, int]:
    roots = negacyclic_roots(n, q)
    forward = np.empty((n, n), dtype=np.int64)
    inverse = np.empty((n, n), dtype=np.int64)
    for row, r in enumerate(roots):
        inv_r = pow(r, q - 2, q)
        cur_f = 1; cur_i = 1
        for col in range(n):
            forward[row, col] = cur_f
            inverse[col, row] = cur_i
            cur_f = (cur_f * r) % q
            cur_i = (cur_i * inv_r) % q
    return forward, inverse, pow(n, -1, q)

def spec_forward(poly: List[int], q: int) -> List[int]:
    n = len(poly)
    forward, _, _ = negacyclic_eval_matrices(n, q)
    vec = np.array([int(x % q) for x in poly], dtype=np.int64)
    out = (forward @ vec) % q
    return [int(x) for x in out.tolist()]

def spec_inverse(spec: List[int], q: int) -> List[int]:
    n = len(spec)
    _, inverse, inv_n = negacyclic_eval_matrices(n, q)
    vec = np.array([int(x % q) for x in spec], dtype=np.int64)
    out = (inverse @ vec) % q
    out = (out * inv_n) % q
    return [int(x) for x in out.tolist()]

def _rank_indices(seed: bytes, tag: bytes, n: int) -> List[int]:
    scored =[(hashlib.sha256(seed + tag + i.to_bytes(4, "little")).digest(), i) for i in range(n)]
    scored.sort()
    return [i for _, i in scored]

def _special_constants(q: int) -> tuple[int, int, int, int, int]:
    g = primitive_root(q)
    return g, pow(g, (q - 1) // 4, q), pow(g, (q - 1) // 8, q), pow(pow(g, (q - 1) // 8, q), 2, q), pow(g, 73, q)

def _band_layout(seed: bytes, n: int) -> tuple:
    order = _rank_indices(seed, b"/band-layout", n)
    return (order[:80], order[80:160], order[160:256], order[256:352], order[352:])

def classify_slot(u: int, v: int, q: int) -> int:
    _, _, _, sigma, tau = _special_constants(q)
    if (u * u + 1) % q == 0: return 0
    if (v * v - sigma) % q == 0: return 1
    if v % q == (u * u) % q: return 2
    if (u * v - tau) % q == 0: return 3
    return 4

def _pick_value(seed: bytes, tag: bytes, idx: int, q: int, accept: Callable[[int], bool]) -> int:
    counter = 0
    while True:
        digest = hashlib.sha256(seed + tag + idx.to_bytes(4, "little") + counter.to_bytes(2, "little")).digest()
        v = (int.from_bytes(digest[:2], "little") % (q - 1)) + 1
        if accept(v): return v
        counter += 1

def expand_mask_spectra(n=N, q=Q) -> tuple[List[int], List[int]]:
    band0, band1, band2, band3, live = _band_layout(LAYOUT_SEED, n)
    _, root_minus_one, sigma_root, sigma, tau = _special_constants(q)
    h_hat = [0] * n; g_hat = [0] * n

    for idx in band0:
        bit = hashlib.sha256(MASK_H_SEED + b"/band0/u" + idx.to_bytes(4, "little")).digest()[0] & 1
        u = root_minus_one if bit == 0 else (-root_minus_one) % q
        v = _pick_value(MASK_G_SEED, b"/band0/v", idx, q, lambda x, uu=u: classify_slot(uu, x, q) not in (1, 2, 3))
        h_hat[idx] = u; g_hat[idx] = v

    for idx in band1:
        bit = hashlib.sha256(MASK_G_SEED + b"/band1/v" + idx.to_bytes(4, "little")).digest()[0] & 1
        v = sigma_root if bit == 0 else (-sigma_root) % q
        u = _pick_value(MASK_H_SEED, b"/band1/u", idx, q, lambda x, vv=v: classify_slot(x, vv, q) not in (0, 2, 3))
        h_hat[idx] = u; g_hat[idx] = v

    for idx in band2:
        u = _pick_value(MASK_H_SEED, b"/band2/u", idx, q, lambda x: x != 0 and (x * x + 1) % q != 0 and ((x * x) % q) != sigma_root and ((x * x) % q) != (-sigma_root) % q and (x * ((x * x) % q) - tau) % q != 0)
        v = (u * u) % q
        h_hat[idx] = u; g_hat[idx] = v

    for idx in band3:
        u = _pick_value(MASK_H_SEED, b"/band3/u", idx, q, lambda x: x != 0 and (x * x + 1) % q != 0 and classify_slot(x, (tau * pow(x, -1, q)) % q, q) not in (1, 2))
        v = (tau * pow(u, -1, q)) % q
        h_hat[idx] = u; g_hat[idx] = v

    for idx in live:
        counter = 0
        while True:
            du = hashlib.sha256(MASK_H_SEED + b"/live/u" + idx.to_bytes(4, "little") + counter.to_bytes(2, "little")).digest()
            dv = hashlib.sha256(MASK_G_SEED + b"/live/v" + idx.to_bytes(4, "little") + counter.to_bytes(2, "little")).digest()
            u = (int.from_bytes(du[:2], "little") % (q - 1)) + 1
            v = (int.from_bytes(dv[:2], "little") % (q - 1)) + 1
            if classify_slot(u, v, q) == 4:
                h_hat[idx] = u; g_hat[idx] = v
                break
            counter += 1

    return h_hat, g_hat

def main_secret_coeff(sample_hat: Sequence[int], u: int, v: int, q: int) -> int:
    u2 = (u * u) % q; v2 = (v * v) % q
    return (sample_hat[0] + u * sample_hat[1] + v * sample_hat[2] + u2 * sample_hat[3] + (u * v % q) * sample_hat[4] + v2 * sample_hat[5] + (u2 * v % q) * sample_hat[6]) % q

# ==========================================
# PHẦN EXPLOIT CHÍNH
# ==========================================
def get_sample_data(sample_dict):
    a_hex = sample_dict["a_hex"]
    b_hex = sample_dict["b_hex"]
    a_polys =[unpack_poly14(bytes.fromhex(hx), N, Q) for hx in a_hex]
    b_poly = unpack_poly14(bytes.fromhex(b_hex), N, Q)
    
    a_hats =[spec_forward(p, Q) for p in a_polys]
    b_hat = spec_forward(b_poly, Q)
    sample_hats_by_idx = [[a_hats[j][i] for j in range(21)] for i in range(N)]
    return sample_hats_by_idx, b_hat

def solve():
    HOST = "dyn-03.midnightflag.fr"
    PORT = 10228

    print("[*] Connecting to server...")
    io = pwn.remote(HOST, PORT)

    samples = []
    print("[*] Gathering 3 samples from server...")
    for _ in range(3):
        io.recvuntil(b"> ")
        io.sendline(b"2")
        resp = io.recvline()
        samples.append(json.loads(resp))

    print("[*] Expanding mask spectra (mất chút thời gian để hash)...")
    h_hat, g_hat = expand_mask_spectra()
    _, _, _, _, live = _band_layout(LAYOUT_SEED, N)

    print("[*] Processing samples via NTT...")
    sample_data =[get_sample_data(s) for s in samples]

    err_set = set(int(x % Q) for x in[-2, -1, 0, 1, 2])

    print("[*] Recovering the NTT components of the main secret...")
    s0_hat = [0] * N
    
    # Duyệt qua các vị trí trong dải tín hiệu "live" để bẻ khóa
    for i in live:
        u = h_hat[i]
        v = g_hat[i]
        
        valid_S =[]
        for S in range(-5, 6): # Thử mọi S từ -5 đến 5
            S_mod = int(S % Q)
            possible = True
            
            # Nếu đoán S đúng, phương sai (e) phải luôn thuộc [-2, 2] trên mọi sample!
            for (shat, bhat) in sample_data:
                A = main_secret_coeff(shat[i], u, v, Q)
                e = (bhat[i] - S_mod * A) % Q
                if e not in err_set:
                    possible = False
                    break
                    
            if possible:
                valid_S.append(S_mod)
                
        if valid_S:
            s0_hat[i] = valid_S[0]

    print("[*] Doing Inverse NTT to recover s_base...")
    s_base = spec_inverse(s0_hat, Q)

    print("[*] Submitting recovered secret to server...")
    io.recvuntil(b"> ")
    io.sendline(b"4")
    io.recvuntil(b"> ")
    io.sendline(json.dumps(s_base).encode())
    
    result = io.recvline().decode()
    print("[+] SUCCESS! Server response:", result.strip())
    
    io.close()

if __name__ == "__main__":
    solve()