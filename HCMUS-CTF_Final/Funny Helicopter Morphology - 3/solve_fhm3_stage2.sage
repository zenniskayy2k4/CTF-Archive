#!/usr/bin/env sage
from sage.all import *
import re, ast, sys, itertools, string

N = 8
SECRET_BITS = 178
T_MIN = ZZ(1) << (SECRET_BITS - 1)
T_MAX = ZZ(1) << SECRET_BITS
B_BOUND = 64

# OpenFHE ringDim=8 CRT primes for depth=3: first 4 primes below 2^60, =1 mod 16.
def aux_primes(count=4):
    base = ZZ(1) << 60
    out = []
    x = base - 1
    while len(out) < count:
        if x % 16 == 1 and x.is_prime():
            out.append(ZZ(x))
        x -= 1
    return out

AUX_PRIMES = aux_primes(4)
Q_AUX = prod(AUX_PRIMES)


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
        s_aux = get_list('s_aux_centered')
        print('[+] using s_aux_centered from recovered_exact.txt')
    else:
        s_aux = get_list('s_aux')
        print('[+] using s_aux from file')
    return q, enc, s_aux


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
        for j in range(N):
            k = i + j
            val = ZZ(a[i]) * ZZ(b[j])
            if k >= N:
                out[k - N] -= val
            else:
                out[k] += val
    return out


def conv_mod(a, b, q):
    return [ZZ(x) % q for x in conv(a, b)]


def inv_poly_mod(poly, q):
    R.<x> = PolynomialRing(Zmod(q))
    f = sum((ZZ(poly[i]) % q) * x**i for i in range(N))
    modpoly = x**N + 1
    g, u, v = xgcd(f, modpoly)
    if g.degree() != 0 or ZZ(g[0]) == 0:
        return None
    invg = Zmod(q)(g[0])**(-1)
    h = (u * invg) % modpoly
    return [ZZ(h[i]) % q for i in range(N)]


def lift_residues_from_main(values, q_main, q_aux):
    # Source stores s_aux % q_main. If q_aux > q_main, residues in [q_main,q_aux)
    # fold to [0, q_aux-q_main). Usually this interval is tiny, so ambiguity is rare.
    delta = q_aux - q_main
    lifted = []
    ambiguous = []
    for i, v in enumerate(values):
        v = ZZ(v) % q_main
        opts = [v]
        if v < delta:
            opts.append(v + q_main)
            ambiguous.append(i)
        lifted.append(opts)
    print('[+] q_aux guess =', q_aux)
    print('[+] q_aux - q_main bits =', delta.nbits())
    print('[+] ambiguous folded positions =', ambiguous)
    return lifted


def iter_lift_candidates(opts, max_amb=12):
    amb = [i for i, o in enumerate(opts) if len(o) > 1]
    if len(amb) > max_amb:
        print('[!] too many ambiguous lifts; using lower lift only')
        yield [o[0] for o in opts]
        return
    base = [o[0] for o in opts]
    for bits in range(1 << len(amb)):
        cur = base[:]
        for j, idx in enumerate(amb):
            if (bits >> j) & 1:
                cur[idx] = opts[idx][1]
        yield cur


def chunk_centered(s_res_qaux, q_aux):
    return [[center_mod(s_res_qaux[i * N + j], q_aux) for j in range(N)] for i in range(4)]


def find_B_pair(Sa, Sb, q, scale=4096, max_rows=50):
    # Find small x=(Bb, -Ba) with Sa*Bb - Sb*Ba = small mod q.
    Ma = negacyclic_matrix(Sa)
    Mb = negacyclic_matrix(Sb)
    C = Matrix(ZZ, N, 2 * N)
    for r in range(N):
        for c in range(N):
            C[r, c] = Ma[r, c]
            C[r, N + c] = -Mb[r, c]

    rows = []
    for j in range(2 * N):
        row = [ZZ(0)] * (2 * N + N)
        row[j] = scale
        for i in range(N):
            row[2 * N + i] = center_mod(C[i, j], q)
        rows.append(row)
    for i in range(N):
        row = [ZZ(0)] * (2 * N + N)
        row[2 * N + i] = q
        rows.append(row)

    M = Matrix(ZZ, rows)
    L = M.LLL()
    cands = []
    for rid in range(min(max_rows, L.nrows())):
        row = [ZZ(x) for x in L.row(rid)]
        if all(x == 0 for x in row):
            continue
        if any(row[j] % scale != 0 for j in range(2 * N)):
            continue
        xvec = [row[j] // scale for j in range(2 * N)]
        if max(abs(v) for v in xvec) > 4 * B_BOUND:
            continue
        if max(abs(v) for v in xvec) == 0:
            continue
        residual = [center_mod(row[2 * N + i], q) for i in range(N)]
        score = max(abs(v) for v in residual)
        # Bb = first half, Ba = -second half
        Bb = xvec[:N]
        Ba = [-v for v in xvec[N:]]
        cands.append((score, Ba, Bb, residual, rid))
    cands.sort(key=lambda t: (t[0], max(abs(v) for v in t[1] + t[2])))
    return cands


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
    # rational least squares; dimension only 8, fast.
    sol = (A.transpose() * A).solve_right(A.transpose() * b)
    T = [ZZ(round(sol[i])) for i in range(N)]
    errs = []
    for row, val in zip(rows, rhs):
        pred = sum(ZZ(row[j]) * T[j] for j in range(N))
        errs.append(ZZ(val) - pred)
    return T, errs


def normalize_T_candidates(T):
    # Due unit ambiguity: try +/- x^k*T and keep sorted positive 178-bit candidate.
    out = []
    for sign in [1, -1]:
        base = [sign * ZZ(x) for x in T]
        for k in range(N):
            cand = xk_mul(base, k)
            if all(T_MIN <= x < T_MAX for x in cand) and all(cand[i] <= cand[i+1] for i in range(N-1)):
                out.append(cand)
    # dedupe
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
        # source uses 16 low bytes of BigInteger coeff
        for j in range(16):
            key.append(int((c >> (8*j)) & 0xff))
    pt = bytearray(bytes.fromhex(enc_hex))
    for i, mask in enumerate(key):
        pt[i % len(pt)] ^= mask
    raw = bytes(pt).decode(errors='replace')
    clean = re.sub(r'[0-9a-f]+$', '', raw)
    return raw, 'HCMUS-CTF{' + clean + '}'


def looks_ok(raw):
    allowed = set(string.ascii_letters + string.digits + '_-{}[]().,:;!?@#$%^&*+=/\\|\'\" <>~`')
    return sum(ch in allowed for ch in raw) >= int(0.90 * len(raw))


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else 'recovered_exact.txt'
    q_main, enc, s_in = read_kv(path)
    opts = lift_residues_from_main(s_in, q_main, Q_AUX)

    for lift_id, s_res in enumerate(iter_lift_candidates(opts)):
        print('========== lift candidate', lift_id, '==========')
        S = chunk_centered(s_res, Q_AUX)
        for i, ch in enumerate(S):
            print('S%d maxbit =' % i, max(abs(x) for x in ch).nbits())

        # Try pair 0,1 first, then other pairs.
        pair_solutions = []
        for a, b in itertools.combinations(range(4), 2):
            print('[*] recovering B pair', a, b)
            cands = find_B_pair(S[a], S[b], Q_AUX, scale=4096)
            print('    candidates:', len(cands))
            for score, Ba, Bb, residual, rid in cands[:5]:
                print('    row=%d score=%s maxB=%d' % (rid, score, max(abs(x) for x in Ba + Bb)))
                pair_solutions.append((score, a, b, Ba, Bb))

        pair_solutions.sort(key=lambda z: z[0])
        for score, a, b, Ba, Bb in pair_solutions[:20]:
            B_chunks = [None] * 4
            B_chunks[a] = Ba
            B_chunks[b] = Bb
            # Recover other Bc from relation S_a*Bc - S_c*Ba ~= small.
            ok = True
            for c in range(4):
                if B_chunks[c] is not None:
                    continue
                cands = find_B_pair(S[a], S[c], Q_AUX, scale=4096)
                if not cands:
                    ok = False; break
                _, Ba2, Bc, _, _ = cands[0]
                # Ba2 should be proportional/equal to Ba. Require exact or negated; otherwise still try.
                B_chunks[c] = Bc
            if not ok:
                continue

            T_approx, errs = solve_T_from_B(S, B_chunks)
            maxerr = max(abs(e) for e in errs)
            print('[*] T approx maxerr =', maxerr, 'bits', max(abs(x) for x in T_approx).nbits())
            Tcands = normalize_T_candidates(T_approx)
            if not Tcands:
                continue
            for T in Tcands:
                raw, flag = decrypt(enc, T)
                print('[+] T =', T)
                print('[+] raw =', repr(raw))
                print('[+] flag =', flag)
                if looks_ok(raw):
                    open('solve_fhm3_stage2_success.txt','w').write('T = '+repr([int(x) for x in T])+'\nraw = '+raw+'\nflag = '+flag+'\n')
                    return
    print('[!] failed. If S maxbit is around 239, rerun exact stage1 first: solve_fhm3_exact_stage1.sage')

if __name__ == '__main__':
    main()
