#!/usr/bin/env python3
# Run with: sage -python solve_rune_dice_casino.py
# Optional: change HOST/PORT below or pass them as argv[1], argv[2].

import socket
import struct
import sys
import random
from itertools import combinations

try:
    from sage.all import ZZ, Zmod, PolynomialRing, Matrix, inverse_mod
except Exception as exc:
    print('[!] This exploit needs SageMath. Run: sage -python solve_rune_dice_casino.py')
    raise

HOST = sys.argv[1] if len(sys.argv) > 1 else '152.42.180.143'
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 5000
BUILD = 'v4-coron-coppersmith-20260628'
print('[*] solve_rune_dice_casino build:', BUILD)

# Challenge constants
TOKEN_SECRET_LEN = 16
LFSR_DEGREE = 96
LFSR_WANTED = 128
LCG_C = 1442695040888963407
LCG_BITS = 22
LCG_WANTED = 8
JACKPOT_TURNS = 120
JACKPOT_TARGET = 600

# -----------------------------------------------------------------------------
# Small IO wrapper
# -----------------------------------------------------------------------------
class Remote:
    def __init__(self, host, port):
        self.s = socket.create_connection((host, port))
        self.f = self.s.makefile('rwb', buffering=0)

    def recvline(self):
        line = self.f.readline()
        if not line:
            raise EOFError('connection closed')
        text = line.decode(errors='replace').rstrip('\n')
        print('<<', text)
        return text

    def sendline(self, data):
        if isinstance(data, str):
            data = data.encode()
        print('>>', data[:160].decode(errors='replace') + ('...' if len(data) > 160 else ''))
        self.f.write(data + b'\n')

    def close(self):
        self.s.close()


def after_eq(line):
    return line.split('=', 1)[1].strip()

# -----------------------------------------------------------------------------
# Booth: bivariate Coppersmith for the 32-byte charm.
# -----------------------------------------------------------------------------
def _center_mod(v, N):
    v = ZZ(v) % ZZ(N)
    if v > ZZ(N) // 2:
        v -= ZZ(N)
    return ZZ(v)


def _recover_y_from_x(N, aa, bb, cc, dd, ee, ff, rx, Y):
    """Given x, solve the original quadratic for the small y modulo N."""
    RY = PolynomialRing(Zmod(N), 'Yv')
    Yv = RY.gen()
    py = RY(bb) * Yv**2 + RY(cc * rx + ee) * Yv + RY(aa * rx * rx + dd * rx + ff)
    for ry0 in py.small_roots(X=Y, beta=1.0):
        ry = ZZ(ry0)
        if 0 <= ry < Y and (aa*rx*rx + bb*ry*ry + cc*rx*ry + dd*rx + ee*ry + ff) % N == 0:
            return int(ry)
    return None


def _try_roots_from_integer_poly(g, f_mod_zz, N, orig_coeffs, X, Y):
    """
    If g(x0,y0) == 0 over ZZ and f(x0,y0) == 0 mod N, then
    resultant_y(g, f)(x0) == 0 mod N.  This needs only one good LLL
    polynomial, and is much more reliable than waiting for two independent
    exact polynomials from the lattice.
    """
    aa, bb, cc, dd, ee, ff = orig_coeffs
    PR = g.parent()
    x, y = PR.gens()

    # Skip very high-degree resultants: univariate Coppersmith bound would be
    # too tight for a 128-bit root. Degree <= 8 is ideal for a 1036-bit modulus.
    try:
        if g.total_degree() > 7:
            return None
    except Exception:
        pass

    try:
        resx = g.resultant(f_mod_zz, y)
    except Exception:
        return None
    if resx == 0:
        return None

    # First try exact integer roots. This is cheap when g is genuinely zero at
    # the target root and the resultant has a small linear factor.
    rx_candidates = []
    try:
        for r, _ in resx.univariate_polynomial().roots(ring=ZZ):
            rx_candidates.append(ZZ(r))
    except Exception:
        pass

    # Then try univariate Coppersmith modulo N on the resultant.
    try:
        Rn = PolynomialRing(Zmod(N), 'Xn')
        Xn = Rn.gen()
        tmp = Rn(0)
        # resx is in ZZ[x]; convert coefficient-by-coefficient.
        for (ex, ey), coeff in resx.dict().items():
            if ey == 0:
                tmp += Rn(coeff) * Xn**ex
        if tmp != 0 and tmp.degree() > 0:
            # Normalize when possible; Sage's small_roots is happier on monic polys.
            lc = ZZ(tmp.leading_coefficient())
            try:
                inv_lc = inverse_mod(lc, ZZ(N))
                tmp = Rn(inv_lc) * tmp
            except Exception:
                pass
            for r in tmp.small_roots(X=X, beta=1.0):
                rx_candidates.append(ZZ(r))
    except Exception:
        pass

    for rx in sorted(set(rx_candidates)):
        if 0 <= rx < X:
            ry = _recover_y_from_x(N, aa, bb, cc, dd, ee, ff, int(rx), Y)
            if ry is not None:
                charm = int(rx).to_bytes(16, 'big') + int(ry).to_bytes(16, 'big')
                print('[+] charm =', charm.hex())
                return charm
    return None


def _poly_from_scaled_row(PR, row, monomials, scales):
    g = PR(0)
    for i, mon in enumerate(monomials):
        if row[i]:
            if row[i] % scales[i] != 0:
                return None
            g += ZZ(row[i] // scales[i]) * mon
    return g if g != 0 else None


def _recover_y_exact_from_pair(g1, g2, rx, N, orig_coeffs, X, Y):
    aa, bb, cc, dd, ee, ff = orig_coeffs
    PR = g1.parent()
    x, y = PR.gens()
    candidates = []
    for g in (g1, g2):
        try:
            gy = g(ZZ(rx), y).univariate_polynomial()
            for r, _ in gy.roots(ring=ZZ):
                candidates.append(ZZ(r))
        except Exception:
            pass
    for ry in sorted(set(candidates)):
        if 0 <= ry < Y and (aa*rx*rx + bb*ry*ry + cc*rx*ry + dd*rx + ee*ry + ff) % N == 0:
            return int(ry)
    return _recover_y_from_x(N, aa, bb, cc, dd, ee, ff, int(rx), Y)


def _extract_roots_from_polys(polys, f, N, orig, X, Y, max_polys=70):
    PR = f.parent()
    x, y = PR.gens()

    # 1) Pairwise exact route. If two LLL polys vanish over ZZ at the root,
    # their resultant has x0 as an ordinary integer root.
    useful = []
    seen = set()
    for g in polys:
        if g is None or g == 0:
            continue
        # Avoid constants / pure multiples that cannot determine a point.
        try:
            if g.degree(x) == 0 and g.degree(y) == 0:
                continue
        except Exception:
            pass
        key = str(g)
        if key not in seen:
            seen.add(key)
            useful.append(g)
        if len(useful) >= max_polys:
            break

    for idx, (g1, g2) in enumerate(combinations(useful, 2)):
        if idx and idx % 500 == 0:
            print(f'[*]   checked {idx} polynomial pairs')
        try:
            res = g1.resultant(g2, y)
            if res == 0:
                continue
            rx_candidates = []
            try:
                uni = res.univariate_polynomial()
                for r, _ in uni.roots(ring=ZZ):
                    rx_candidates.append(ZZ(r))
            except Exception:
                pass
            for rx in sorted(set(rx_candidates)):
                if 0 <= rx < X:
                    ry = _recover_y_exact_from_pair(g1, g2, rx, N, orig, X, Y)
                    if ry is not None:
                        charm = int(rx).to_bytes(16, 'big') + int(ry).to_bytes(16, 'big')
                        print('[+] charm =', charm.hex())
                        return charm
        except Exception:
            continue

    # 2) Single-polynomial route. resultant(g, f) has x0 as a root modulo N.
    # This is weaker but sometimes succeeds before two exact polys appear.
    for g in useful[:min(max_polys, len(useful))]:
        charm = _try_roots_from_integer_poly(g, f, N, orig, X, Y)
        if charm is not None:
            return charm
    return None


def bivariate_coppersmith_quadratic(N, aa, bb, cc, dd, ee, ff, X=2**128, Y=2**128):
    """
    Recover the two 128-bit halves of charm from
        aa*x^2 + bb*y^2 + cc*x*y + dd*x + ee*y + ff == 0 (mod N).

    This version uses Coron's bivariate construction for a polynomial monic in
    one variable of degree 2. The previous generic triangular shifts are often
    too weak on the live instances and stop at m <= 5 without producing a
    usable short polynomial.
    """
    PR = PolynomialRing(ZZ, names=('x', 'y'))
    x, y = PR.gens()
    orig = (ZZ(aa), ZZ(bb), ZZ(cc), ZZ(dd), ZZ(ee), ZZ(ff))

    def make_monic(poly_axis):
        if poly_axis == 'x':
            inv = inverse_mod(ZZ(aa), ZZ(N))
            # f is monic in x with degree 2.
            coeffs = [ZZ(aa)*inv, ZZ(bb)*inv, ZZ(cc)*inv, ZZ(dd)*inv, ZZ(ee)*inv, ZZ(ff)*inv]
            A, B, C, D, E, F = [_center_mod(v, N) for v in coeffs]
            return A*x**2 + B*y**2 + C*x*y + D*x + E*y + F, x, y, X, Y, False
        else:
            inv = inverse_mod(ZZ(bb), ZZ(N))
            coeffs = [ZZ(aa)*inv, ZZ(bb)*inv, ZZ(cc)*inv, ZZ(dd)*inv, ZZ(ee)*inv, ZZ(ff)*inv]
            A, B, C, D, E, F = [_center_mod(v, N) for v in coeffs]
            # Swap x/y so the polynomial is monic in the first variable.
            fxy = A*y**2 + B*x**2 + C*x*y + D*y + E*x + F
            return fxy, x, y, Y, X, True

    def mon_exp(mon):
        return mon.exponents()[0]

    def coron_shifts(f, m, delta=2):
        shifts = []
        # Coron's basis for f monic in x of degree delta:
        # x^i y^j f^k N^(m-k), 0<=i<delta, 0<=j<=m-k.
        for k in range(m + 1):
            fk = f**k
            Nk = ZZ(N)**(m - k)
            for i in range(delta):
                for j in range(m - k + 1):
                    shifts.append((x**i) * (y**j) * fk * Nk)
        return shifts

    def generic_shifts(f, m, mode):
        shifts = []
        for k in range(m + 1):
            fk = f**k
            Nk = ZZ(N)**(m-k)
            lim = m - k
            if mode == 'triangle':
                pairs = [(i, j) for i in range(lim + 1) for j in range(lim + 1 - i)]
            elif mode == 'square':
                pairs = [(i, j) for i in range(lim + 1) for j in range(lim + 1)]
            else:
                pairs = [(i, j) for i in range(lim + 2) for j in range(lim + 2) if i + j <= lim + 1]
            for i, j in pairs:
                shifts.append((x**i) * (y**j) * fk * Nk)
        return shifts

    # Try monic-in-x and monic-in-y. Random coefficients are invertible except
    # with negligible probability; if not, inverse_mod itself would reveal a
    # factor, but the challenge's random coefficients normally avoid this.
    attempts = []
    for axis in ('x', 'y'):
        try:
            attempts.append((axis, make_monic(axis)))
        except Exception as exc:
            print(f'[!] cannot normalize as monic in {axis}: {exc}')

    for axis, (f, _vx, _vy, BX, BY, swapped) in attempts:
        print(f'[*] Booth Coppersmith: trying Coron basis monic-in-{axis}')
        for m in range(3, 13):
            shifts = coron_shifts(f, m, delta=2)
            monomials = []
            seen = set()
            for g in shifts:
                for mon in g.monomials():
                    e = mon_exp(mon)
                    if e not in seen:
                        seen.add(e)
                        monomials.append(mon)
            monomials.sort(key=lambda mon: (sum(mon_exp(mon)), mon_exp(mon)[0], mon_exp(mon)[1]))
            scales = [ZZ(BX)**mon_exp(mon)[0] * ZZ(BY)**mon_exp(mon)[1] for mon in monomials]
            rows = []
            for g in shifts:
                rows.append([ZZ(g.monomial_coefficient(mon)) * scales[i]
                             for i, mon in enumerate(monomials)])
            print(f'[*] Coppersmith LLL: axis={axis}, basis=coron, m={m}, rows={len(rows)}, cols={len(monomials)}')
            try:
                L = Matrix(ZZ, rows).LLL()
            except Exception as exc:
                print(f'[!] LLL skipped: {exc}')
                continue
            polys = []
            for row in L.rows()[:min(120, L.nrows())]:
                g = _poly_from_scaled_row(PR, row, monomials, scales)
                if g is not None:
                    # If we swapped variables, convert candidate polynomial back
                    # to the original coordinate convention before extraction.
                    if swapped:
                        g = PR(g(y, x))
                    polys.append(g)
            f_orig_coords = f if not swapped else PR(f(y, x))
            charm = _extract_roots_from_polys(polys, f_orig_coords, N, orig, X, Y)
            if charm is not None:
                return charm

    # Fallback: generic shifts. This keeps the old idea, but now tries higher m
    # and both normalizations. It is slower, but useful if Coron basis is unlucky.
    for axis, (f, _vx, _vy, BX, BY, swapped) in attempts:
        for mode in ('triangle', 'dense_triangle', 'square'):
            print(f'[*] Booth Coppersmith: fallback axis={axis}, mode={mode}')
            for m in range(4, 10):
                shifts = generic_shifts(f, m, mode)
                monomials = []
                seen = set()
                for g in shifts:
                    for mon in g.monomials():
                        e = mon_exp(mon)
                        if e not in seen:
                            seen.add(e)
                            monomials.append(mon)
                monomials.sort(key=lambda mon: (sum(mon_exp(mon)), mon_exp(mon)[0], mon_exp(mon)[1]))
                scales = [ZZ(BX)**mon_exp(mon)[0] * ZZ(BY)**mon_exp(mon)[1] for mon in monomials]
                rows = []
                for g in shifts:
                    rows.append([ZZ(g.monomial_coefficient(mon)) * scales[i]
                                 for i, mon in enumerate(monomials)])
                print(f'[*] Coppersmith LLL: axis={axis}, basis={mode}, m={m}, rows={len(rows)}, cols={len(monomials)}')
                try:
                    L = Matrix(ZZ, rows).LLL()
                except Exception as exc:
                    print(f'[!] LLL skipped: {exc}')
                    continue
                polys = []
                for row in L.rows()[:min(120, L.nrows())]:
                    g = _poly_from_scaled_row(PR, row, monomials, scales)
                    if g is not None:
                        if swapped:
                            g = PR(g(y, x))
                        polys.append(g)
                f_orig_coords = f if not swapped else PR(f(y, x))
                charm = _extract_roots_from_polys(polys, f_orig_coords, N, orig, X, Y)
                if charm is not None:
                    return charm

    raise RuntimeError('failed to recover charm; v4 Coppersmith exhausted Coron and generic bases')

# -----------------------------------------------------------------------------
# Vault: inhomogeneous small modular linear system via Kannan embedding.
# -----------------------------------------------------------------------------
def solve_small_mod_linear(N, coeff_rows, targets, bounds_bits, eq_scale_bits=80):
    eq_dim = len(coeff_rows)
    sec_dim = len(coeff_rows[0])
    S = ZZ(1) << eq_scale_bits

    rows = []
    for j in range(sec_dim):
        row = [ZZ(0)] * (sec_dim + eq_dim + 1)
        row[j] = ZZ(1)
        for i in range(eq_dim):
            row[sec_dim + i] = ZZ(coeff_rows[i][j]) * S
        rows.append(row)
    for i in range(eq_dim):
        row = [ZZ(0)] * (sec_dim + eq_dim + 1)
        row[sec_dim + i] = ZZ(N) * S
        rows.append(row)

    target = [ZZ(0)] * (sec_dim + eq_dim + 1)
    for i in range(eq_dim):
        target[sec_dim + i] = ZZ(targets[i]) * S
    target[-1] = ZZ(1)
    rows.append(target)

    print(f'[*] Vault LLL: dim={len(rows)}')
    L = Matrix(ZZ, rows).LLL()
    B = 1 << bounds_bits
    for v in L.rows():
        v = [ZZ(x) for x in v]
        if abs(v[-1]) != 1:
            continue
        if any(v[sec_dim + i] != 0 for i in range(eq_dim)):
            continue
        cand = v[:sec_dim] if v[-1] == -1 else [-x for x in v[:sec_dim]]
        cand = [int(x) for x in cand]
        if all(0 <= x < B for x in cand):
            if all(sum(coeff_rows[i][j] * cand[j] for j in range(sec_dim)) % N == targets[i]
                   for i in range(eq_dim)):
                print('[+] vault vector recovered')
                return cand
    raise RuntimeError('vault LLL did not produce a valid vector')

# -----------------------------------------------------------------------------
# Cashier: SHA-256 secret-prefix MAC length extension.
# -----------------------------------------------------------------------------
_K256 = [
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]

def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xffffffff

def _sha256_compress(chunk, h):
    w = list(struct.unpack('>16I', chunk)) + [0] * 48
    for i in range(16, 64):
        s0 = _rotr(w[i-15], 7) ^ _rotr(w[i-15], 18) ^ (w[i-15] >> 3)
        s1 = _rotr(w[i-2], 17) ^ _rotr(w[i-2], 19) ^ (w[i-2] >> 10)
        w[i] = (w[i-16] + s0 + w[i-7] + s1) & 0xffffffff
    a, b, c, d, e, f, g, hh = h
    for i in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ ((~e) & g)
        temp1 = (hh + S1 + ch + _K256[i] + w[i]) & 0xffffffff
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        temp2 = (S0 + maj) & 0xffffffff
        hh, g, f, e, d, c, b, a = g, f, e, (d + temp1) & 0xffffffff, c, b, a, (temp1 + temp2) & 0xffffffff
    return [(x + y) & 0xffffffff for x, y in zip(h, [a, b, c, d, e, f, g, hh])]

def _sha256_pad(length_bytes):
    return b'\x80' + b'\x00' * ((56 - (length_bytes + 1) % 64) % 64) + (length_bytes * 8).to_bytes(8, 'big')

def sha256_length_extend(mac_hex, known_msg, append, secret_len):
    old_len = secret_len + len(known_msg)
    glue = _sha256_pad(old_len)
    h = list(struct.unpack('>8I', bytes.fromhex(mac_hex)))
    processed = old_len + len(glue)
    data = append + _sha256_pad(processed + len(append))
    for i in range(0, len(data), 64):
        h = _sha256_compress(data[i:i+64], h)
    new_mac = ''.join(f'{x:08x}' for x in h)
    return known_msg + glue + append, new_mac

# -----------------------------------------------------------------------------
# LFSR: Berlekamp-Massey over GF(2).
# -----------------------------------------------------------------------------
def berlekamp_massey_gf2(bits):
    n = len(bits)
    C = [1] + [0] * n
    B = [1] + [0] * n
    L = 0
    m = 1
    for N in range(n):
        d = bits[N]
        for i in range(1, L + 1):
            d ^= C[i] & bits[N - i]
        if d:
            T = C[:]
            for j in range(0, n + 1 - m):
                C[j + m] ^= B[j]
            if 2 * L <= N:
                L = N + 1 - L
                B = T
                m = 1
            else:
                m += 1
        else:
            m += 1
    return L, C[1:L+1]

def predict_lfsr(observed, count=LFSR_WANTED):
    seq = [int(c) for c in observed.strip()]
    start = len(seq)
    L, C = berlekamp_massey_gf2(seq)
    while len(seq) < start + count:
        nxt = 0
        for i, coeff in enumerate(C, 1):
            nxt ^= coeff & seq[-i]
        seq.append(nxt)
    return ''.join(map(str, seq[start:])), L

# -----------------------------------------------------------------------------
# LCG: recover low bits of observed states using small modular linear equations.
# -----------------------------------------------------------------------------
def solve_lcg(a, obs):
    MOD = 1 << 64
    LOW = 1 << (64 - LCG_BITS)
    eq = len(obs) - 1
    n = len(obs)

    for scale_bits in (48, 56, 64, 72):
        S = ZZ(1) << scale_bits
        rows = []
        for j in range(n):
            row = [ZZ(0)] * (n + eq + 1)
            row[j] = ZZ(1)
            for i in range(eq):
                if j == i:
                    row[n + i] += ZZ(a) * S
                if j == i + 1:
                    row[n + i] -= S
            rows.append(row)
        for i in range(eq):
            row = [ZZ(0)] * (n + eq + 1)
            row[n + i] = ZZ(MOD) * S
            rows.append(row)
        target = [ZZ(0)] * (n + eq + 1)
        for i in range(eq):
            const = (a * (obs[i] * LOW) + LCG_C - obs[i + 1] * LOW) % MOD
            target[n + i] = ZZ((-const) % MOD) * S
        target[-1] = ZZ(1)
        rows.append(target)

        print(f'[*] LCG LLL: scale_bits={scale_bits}')
        L = Matrix(ZZ, rows).LLL()
        for v in L.rows():
            v = [ZZ(x) for x in v]
            if abs(v[-1]) != 1:
                continue
            if any(v[n + i] != 0 for i in range(eq)):
                continue
            rem = v[:n] if v[-1] == -1 else [-x for x in v[:n]]
            rem = [int(x) for x in rem]
            if not all(0 <= r < LOW for r in rem):
                continue
            states = [obs[i] * LOW + rem[i] for i in range(n)]
            if all(((states[i] * a + LCG_C) & (MOD - 1)) == states[i + 1] for i in range(eq)):
                s = states[-1]
                leaks = []
                for _ in range(LCG_WANTED):
                    s = (s * a + LCG_C) & (MOD - 1)
                    leaks.append(s >> (64 - LCG_BITS))
                print('[+] LCG state recovered')
                return leaks
    raise RuntimeError('failed to solve truncated LCG')

# -----------------------------------------------------------------------------
# Jackpot: construct an MT19937 cartridge with chosen top-3-bit outputs.
# -----------------------------------------------------------------------------
MT_N = 624
MT_M = 397
MATRIX_A = 0x9908b0df
NVARS = MT_N * 32

def _var(w, b):
    return 1 << (w * 32 + b)

def _temper_expr(bits):
    y = bits[:]
    old = y[:]
    for b in range(32):
        y[b] = old[b] ^ (old[b + 11] if b + 11 < 32 else 0)
    old = y[:]
    mask = 0x9d2c5680
    for b in range(32):
        y[b] = old[b] ^ (old[b - 7] if b >= 7 and ((mask >> b) & 1) else 0)
    old = y[:]
    mask = 0xefc60000
    for b in range(32):
        y[b] = old[b] ^ (old[b - 15] if b >= 15 and ((mask >> b) & 1) else 0)
    old = y[:]
    for b in range(32):
        y[b] = old[b] ^ (old[b + 18] if b + 18 < 32 else 0)
    return y

def _twisted_word_expr(i):
    # Only first 120 words are needed, so i < 624-397.
    out = [_var(i + MT_M, b) for b in range(32)]
    for b in range(30):
        out[b] ^= _var(i + 1, b + 1)
    out[30] ^= _var(i, 31)
    low = _var(i + 1, 0)
    for b in range(32):
        if (MATRIX_A >> b) & 1:
            out[b] ^= low
    return out

def _gf2_solve(rows, nvars=NVARS):
    basis = {}
    aug_bit = 1 << nvars
    var_mask = aug_bit - 1
    for coeff, rhs in rows:
        row = coeff | (rhs << nvars)
        while True:
            v = row & var_mask
            if v == 0:
                if (row >> nvars) & 1:
                    raise ValueError('inconsistent GF(2) system')
                break
            p = v.bit_length() - 1
            if p in basis:
                row ^= basis[p]
            else:
                basis[p] = row
                break
    sol = 0
    for p in sorted(basis):
        row = basis[p]
        rhs = (row >> nvars) & 1
        deps = row & ((1 << p) - 1)
        val = ((deps & sol).bit_count() & 1) ^ rhs
        if val:
            sol |= 1 << p
    return sol

def make_mt_cartridge(desired_top3):
    rows = []
    for i, val in enumerate(desired_top3):
        bits = _temper_expr(_twisted_word_expr(i))
        for out_bit, val_bit in ((31, 2), (30, 1), (29, 0)):
            rows.append((bits[out_bit], (val >> val_bit) & 1))
    # Server checksum: XOR of all 32-bit words, then low byte, must be 0.
    for b in range(8):
        coeff = 0
        for w in range(MT_N):
            coeff ^= _var(w, b)
        rows.append((coeff, 0))

    sol = _gf2_solve(rows)
    words = []
    for w in range(MT_N):
        x = 0
        for b in range(32):
            x |= ((sol >> (w * 32 + b)) & 1) << b
        words.append(x)

    # Sanity checks.
    cs = 0
    for w in words:
        cs ^= w
    assert (cs & 0xff) == 0
    rng = random.Random()
    rng.setstate((3, tuple(words + [624]), None))
    got = [rng.getrandbits(3) for _ in range(len(desired_top3))]
    assert got == desired_top3
    return b''.join(w.to_bytes(4, 'big') for w in words)

def d6(rng):
    while True:
        v = rng.getrandbits(3)
        if v < 6:
            return v + 1

def public_lane(turn):
    return (turn * 5 + 1 + (turn // 7)) % 6

def bytes_to_long(data):
    return int.from_bytes(data, 'big')

def jackpot_cartridge(charm):
    house = random.Random(bytes_to_long(charm))
    desired_top3 = []
    score = 0
    streak = 0
    for turn in range(JACKPOT_TURNS):
        h = d6(house)
        lane = public_lane(turn)
        residue = (5 - h - lane) % 6
        p = 6 if residue == 0 else residue
        desired_top3.append(p - 1)
        outcome = (h + p + lane) % 6
        score += outcome
        if outcome == 5:
            streak += 1
            if streak % 12 == 0:
                score += 3
        else:
            streak = 0
    assert score >= JACKPOT_TARGET
    print('[+] planned jackpot score =', score)
    return make_mt_cartridge(desired_top3)

# -----------------------------------------------------------------------------
# Main exploit flow
# -----------------------------------------------------------------------------
def main():
    r = Remote(HOST, PORT)

    r.recvline()  # == Rune Dice Casino ==
    r.recvline()  # blank
    r.recvline()  # -- booth --
    N_quad = int(after_eq(r.recvline()))
    qa = int(after_eq(r.recvline()))
    qb = int(after_eq(r.recvline()))
    qc = int(after_eq(r.recvline()))
    qd = int(after_eq(r.recvline()))
    qe = int(after_eq(r.recvline()))
    qf = int(after_eq(r.recvline()))
    r.recvline()  # Send: 1
    r.sendline('1')

    # Recover charm from the booth while all parameters are fresh.
    charm = bivariate_coppersmith_quadratic(N_quad, qa, qb, qc, qd, qe, qf)

    N_vault = int(after_eq(r.recvline()))
    eq_dim = int(after_eq(r.recvline()))
    sec_dim = int(after_eq(r.recvline()))
    bound_bits = int(after_eq(r.recvline()))
    M = [[0] * sec_dim for _ in range(eq_dim)]
    t = [0] * eq_dim
    for i in range(eq_dim):
        for j in range(sec_dim):
            M[i][j] = int(after_eq(r.recvline()))
        t[i] = int(after_eq(r.recvline()))
    r.recvline()  # Send: s0 ...
    svec = solve_small_mod_linear(N_vault, M, t, bound_bits)
    r.sendline(' '.join(map(str, svec)))
    r.recvline()  # VAULT = OPEN

    r.recvline()  # blank
    r.recvline()  # -- cashier desk --
    ticket_msg = after_eq(r.recvline()).encode()
    ticket_mac = after_eq(r.recvline())
    forged_msg, forged_mac = sha256_length_extend(ticket_mac, ticket_msg, b'&admin=true', TOKEN_SECRET_LEN)
    r.sendline(forged_msg.hex() + '|' + forged_mac)
    r.recvline()  # CLEARANCE = GRANTED

    r.recvline()  # blank
    r.recvline()  # -- wheel --
    observed = after_eq(r.recvline())
    r.recvline()  # Send next bits
    lfsr_answer, L = predict_lfsr(observed)
    print('[+] BM linear complexity =', L)
    r.sendline(lfsr_answer)
    r.recvline()  # WHEEL = synchronized

    r.recvline()  # --lcg slots--
    lcg_a = int(after_eq(r.recvline()))
    _lcg_c = int(after_eq(r.recvline()))
    _lcg_bits = int(after_eq(r.recvline()))
    obs = list(map(int, after_eq(r.recvline()).split()))
    r.recvline()  # Send next leaks
    leaks = solve_lcg(lcg_a, obs)
    r.sendline(' '.join(map(str, leaks)))
    r.recvline()  # LCG = predicted

    r.recvline()  # blank
    r.recvline()  # -- jackpot table --
    r.recvline()  # Send cartridge
    cartridge = jackpot_cartridge(charm)
    r.sendline(cartridge.hex())

    # Print SCORE and FLAG.
    try:
        while True:
            r.recvline()
    except EOFError:
        pass

if __name__ == '__main__':
    main()
