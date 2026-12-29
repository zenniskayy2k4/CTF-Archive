#!/usr/bin/env sage
from sage.all import *
import re, ast, sys, itertools, string

N = 8
SECRET_BITS = 178
T_MIN = ZZ(1) << (SECRET_BITS - 1)
T_MAX = ZZ(1) << SECRET_BITS
B_BOUND = 64


def read_kv(path):
    txt = open(path, 'r').read()
    def get_int(name):
        m = re.search(rf"^{name} = (\d+)", txt, re.M)
        if not m:
            raise ValueError("missing " + name)
        return ZZ(m.group(1))
    def get_hex(name):
        m = re.search(rf"^{name} = ([0-9a-fA-F]+)", txt, re.M)
        if not m:
            raise ValueError("missing " + name)
        return m.group(1)
    def get_list(name):
        m = re.search(rf"^{name} = (\[.*?\])", txt, re.S | re.M)
        if not m:
            raise ValueError("missing " + name)
        return [ZZ(x) for x in ast.literal_eval(m.group(1))]
    q = get_int('q')
    enc = get_hex('enc')
    if re.search(r"^s_aux_centered = ", txt, re.M):
        s = get_list('s_aux_centered')
        centered = True
        print('[+] using exact centered s_aux')
    else:
        s = get_list('s_aux')
        centered = False
        print('[+] using residue s_aux; centering modulo q')
    return q, enc, s, centered


def center_mod(x, q):
    x = ZZ(x) % q
    if x > q // 2:
        x -= q
    return ZZ(x)


def xk_mul(poly, k):
    n = len(poly)
    out = [ZZ(0)] * n
    for i in range(n):
        j = i + k
        if j >= n:
            out[j - n] -= ZZ(poly[i])
        else:
            out[j] += ZZ(poly[i])
    return out


def negacyclic_matrix(poly):
    A = []
    for row in range(N):
        line = []
        for col in range(N):
            idx = row - col
            if idx >= 0:
                line.append(ZZ(poly[idx]))
            else:
                line.append(ZZ(-poly[idx + N]))
        A.append(line)
    return Matrix(ZZ, A)


def conv(a, b):
    out = [ZZ(0)] * N
    for i in range(N):
        ai = ZZ(a[i])
        if ai == 0:
            continue
        for j in range(N):
            k = i + j
            val = ai * ZZ(b[j])
            if k >= N:
                out[k - N] -= val
            else:
                out[k] += val
    return out


def normalize_sign(Bs):
    # deterministic sign: first nonzero of B0 positive
    B0 = Bs[0]
    for x in B0:
        if x != 0:
            if x < 0:
                return [[-v for v in B] for B in Bs]
            break
    return Bs


def find_B_pair_int(Sa, Sb, scale=4096, max_rows=80):
    # Find small (Ba,Bb) with Sa*Bb - Sb*Ba small over integers.
    Ma = negacyclic_matrix(Sa)
    Mb = negacyclic_matrix(Sb)
    C = Matrix(ZZ, N, 2 * N)
    for r in range(N):
        for c in range(N):
            C[r, c] = Ma[r, c]      # Bb half
            C[r, N + c] = -Mb[r, c] # Ba half negated below

    rows = []
    for j in range(2 * N):
        row = [ZZ(0)] * (2 * N + N)
        row[j] = scale
        for i in range(N):
            row[2 * N + i] = C[i, j]
        rows.append(row)

    L = Matrix(ZZ, rows).LLL()
    cands = []
    for rid in range(min(max_rows, L.nrows())):
        row = [ZZ(x) for x in L.row(rid)]
        if all(x == 0 for x in row):
            continue
        if any(row[j] % scale != 0 for j in range(2 * N)):
            continue
        xvec = [row[j] // scale for j in range(2 * N)]
        if max(abs(v) for v in xvec) == 0:
            continue
        if max(abs(v) for v in xvec) > 4 * B_BOUND:
            continue
        residual = row[2 * N:]
        score = max(abs(v) for v in residual)
        Bb = xvec[:N]
        Ba = [-v for v in xvec[N:]]
        cands.append((score, Ba, Bb, residual, rid))
    cands.sort(key=lambda t: (t[0], max(abs(v) for v in t[1] + t[2])))
    return cands


def same_or_neg(a, b):
    if a == b:
        return 1
    if a == [-x for x in b]:
        return -1
    return 0


def solve_T_from_B(S_chunks, B_chunks):
    rows = []
    rhs = []
    for S, B in zip(S_chunks, B_chunks):
        MB = negacyclic_matrix(B)
        for i in range(N):
            rows.append([ZZ(x) for x in MB.row(i)])
            rhs.append(ZZ(S[i]))
    A = Matrix(ZZ, rows)
    b = vector(ZZ, rhs)
    sol = (A.transpose() * A).solve_right(A.transpose() * b)
    T = [ZZ(round(sol[i])) for i in range(N)]
    errs = []
    for row, val in zip(rows, rhs):
        pred = sum(ZZ(row[j]) * T[j] for j in range(N))
        errs.append(ZZ(val) - pred)
    return T, errs


def normalize_T_candidates(T):
    out = []
    for sign in [1, -1]:
        base = [sign * ZZ(x) for x in T]
        for k in range(N):
            cand = xk_mul(base, k)
            if all(T_MIN <= x < T_MAX for x in cand) and all(cand[i] <= cand[i+1] for i in range(N-1)):
                out.append(cand)
    seen = set(); uniq = []
    for c in out:
        t = tuple(map(int, c))
        if t not in seen:
            seen.add(t); uniq.append(c)
    return uniq


def decrypt(enc_hex, T):
    key = bytearray()
    for coeff in T:
        c = ZZ(coeff)
        # Part 3 uses low 16 bytes per 178-bit coefficient.
        for j in range(16):
            key.append(int((c >> (8 * j)) & 0xff))
    ct = bytes.fromhex(enc_hex)
    pt = bytes([ct[i] ^ key[i % len(key)] for i in range(len(ct))])
    raw = pt.decode(errors='replace')
    clean = re.sub(r'[0-9a-f]+$', '', raw)
    return raw, 'HCMUS-CTF{' + clean + '}'


def looks_ok(raw):
    allowed = set(string.ascii_letters + string.digits + '_-{}[]().,:;!?@#$%^&*+=/\\|\'\" <>~`')
    return sum(ch in allowed for ch in raw) >= int(0.90 * len(raw)) and '-' in raw


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else 'recovered_exact.txt'
    q, enc, s, is_centered = read_kv(path)
    if len(s) != 32:
        raise ValueError('expected 32 s_aux coefficients')
    if not is_centered:
        s = [center_mod(x, q) for x in s]

    S = [[ZZ(s[i * N + j]) for j in range(N)] for i in range(4)]
    for i, ch in enumerate(S):
        print('S%d maxbit =' % i, max(abs(x) for x in ch).nbits())
    if max(max(abs(x) for x in ch).nbits() for ch in S) > 205:
        print('[!] s_aux still looks wrong: maxbit too large. Re-run exact stage1; do not use approximate stage1.')
        return

    pair01 = find_B_pair_int(S[0], S[1], scale=4096)
    print('[+] pair 0,1 candidates =', len(pair01))
    for score, Ba, Bb, residual, rid in pair01[:10]:
        print('    rid=%d score=%s maxB=%d' % (rid, score, max(abs(x) for x in Ba + Bb)))

    tried = 0
    for score, B0, B1, _, _ in pair01[:20]:
        B_chunks = [None] * 4
        B_chunks[0] = B0
        B_chunks[1] = B1
        ok = True
        for c in [2, 3]:
            cands = find_B_pair_int(S[0], S[c], scale=4096)
            chosen = None
            for sc, Ba2, Bc, _, _ in cands[:40]:
                sg = same_or_neg(Ba2, B0)
                if sg == 1:
                    chosen = Bc
                    break
                if sg == -1:
                    chosen = [-v for v in Bc]
                    break
            if chosen is None:
                ok = False
                break
            B_chunks[c] = chosen
        if not ok:
            continue
        B_chunks = normalize_sign(B_chunks)
        tried += 1
        T_approx, errs = solve_T_from_B(S, B_chunks)
        maxerr = max(abs(e) for e in errs)
        print('[*] try', tried, 'Bmax=', max(max(abs(v) for v in B) for B in B_chunks), 'Tbits=', max(abs(x) for x in T_approx).nbits(), 'Kerr=', maxerr)
        if maxerr > 10**8:
            continue
        for T in normalize_T_candidates(T_approx):
            raw, flag = decrypt(enc, T)
            print('[+] T =', T)
            print('[+] raw =', repr(raw))
            print('[+] flag =', flag)
            if looks_ok(raw):
                open('solve_fhm3_success.txt', 'w').write('T = '+repr([int(x) for x in T])+'\nraw = '+raw+'\nflag = '+flag+'\n')
                print('[+] saved solve_fhm3_success.txt')
                return
    print('[!] failed. Send recovered_exact.txt if this happens; stage1 must be exact and S maxbit should be <=205.')

if __name__ == '__main__':
    main()
