#!/usr/bin/env sage
from sage.all import *
import socket, re, time, itertools, string

HOST = "chall.blackpinker.com"
PORT = 20893

TARGET_N = 16
AUX_N = 8

# fallback lấy từ bài 1; script vẫn cố tự query EVALSUM để lấy lại
FALLBACK_AUX_QS = [
    ZZ(1152921504606846097),
    ZZ(1152921504606846577),
]

def recv_until_regex(sock, pattern, timeout=5.0):
    sock.settimeout(0.2)
    data = b""
    end = time.time() + timeout
    while time.time() < end:
        try:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
            text = data.decode(errors="replace")
            if re.search(pattern, text, re.S):
                return text
        except socket.timeout:
            pass
    return data.decode(errors="replace")

def parse_vec_from_bracket(s):
    if not s.strip():
        return []
    return [ZZ(x.strip()) for x in s.split(",")]

def parse_vec(name, text):
    m = re.search(rf"{name}:\s*\[([^\]]+)\]", text)
    if not m:
        raise ValueError(f"Missing {name}")
    return parse_vec_from_bracket(m.group(1))

def parse_int_line(name, text):
    m = re.search(rf"{re.escape(name)}:\s*(-?\d+)", text)
    if not m:
        raise ValueError(f"Missing {name}")
    return ZZ(m.group(1))

def center_mod(x, q):
    x = ZZ(x) % q
    if x > q // 2:
        x -= q
    return ZZ(x)

def negacyclic_matrix(poly):
    n = len(poly)
    A = []
    for row_i in range(n):
        row = []
        for col in range(n):
            idx = row_i - col
            if idx >= 0:
                row.append(ZZ(poly[idx]))
            else:
                row.append(ZZ(-poly[idx + n]))
        A.append(row)
    return A

def mat_vec(A, v):
    return [sum(ZZ(A[i][j]) * ZZ(v[j]) for j in range(len(v))) for i in range(len(A))]

def signed_ternary_mod_Q(v, Q):
    out = []
    for x in v:
        x = ZZ(x)
        if x == 0:
            out.append(ZZ(0))
        elif x == 1:
            out.append(ZZ(1))
        elif x == Q - 1 or x > Q // 2:
            out.append(ZZ(-1))
        else:
            raise ValueError(f"unexpected ternary value: {x}")
    return out

def parse_samples(chall_text, Q):
    samples = []
    pat = re.compile(r"SAMPLE\s+\d+\s*C1:\s*\[([^\]]+)\]\s*C0:\s*\[([^\]]+)\]", re.S)
    for m in pat.finditer(chall_text):
        c1_raw = parse_vec_from_bracket(m.group(1))
        c0_raw = parse_vec_from_bracket(m.group(2))
        a = signed_ternary_mod_Q(c1_raw, Q)
        c0 = [center_mod(x, Q) for x in c0_raw]
        samples.append((negacyclic_matrix(a), c0))
    if not samples:
        raise ValueError("No challenge samples parsed")
    return samples

def get_aux_q_candidates(host, port):
    try:
        sock = socket.create_connection((host, port), timeout=5)
        recv_until_regex(sock, r"Funny Helicopter|===", timeout=2)
        sock.sendall(b"EVALSUM\n")
        text = recv_until_regex(sock, r"S1:\s*\[[^\]]+\]", timeout=5)
        sock.close()

        B0 = parse_vec("B0", text)
        B1 = parse_vec("B1", text)
        big = [x for x in B0 + B1 if x not in (0, 1)]
        if not big:
            raise ValueError("no Q_aux leak")

        Q_aux = ZZ(big[0]) + 1
        qs = []
        for p, e in factor(Q_aux):
            qs += [ZZ(p)] * e
        print("[+] aux q candidates from EVALSUM:", qs)
        return qs
    except Exception as e:
        print("[!] cannot auto-get aux q candidates, fallback:", e)
        return FALLBACK_AUX_QS[:]

def recover_S_mod_r(samples, r):
    R = Integers(r)

    for A, c0 in samples:
        det = Matrix(ZZ, A).det()
        if gcd(ZZ(det), ZZ(r)) != 1:
            continue

        M = Matrix(R, A)
        try:
            sol = M.inverse() * vector(R, [ZZ(x) % r for x in c0])
        except Exception:
            continue

        Sres = [ZZ(x) for x in sol]

        ok = True
        for A2, c2 in samples:
            pred = mat_vec(A2, Sres)
            for x, y in zip(pred, c2):
                if (ZZ(x) - ZZ(y)) % r != 0:
                    ok = False
                    break
            if not ok:
                break

        if ok:
            print("[+] recovered S mod r using one invertible sample")
            return Sres

    print("[!] no invertible sample modulo r; retry connection")
    return None

def recover_exact_S_from_residue(samples, Sres, r, p):
    # S = Sres + r*h, với r > p/2 thì h_i chỉ là 0/1 nếu hợp lệ.
    free = []
    for i, x in enumerate(Sres):
        if x + r < p:
            free.append(i)

    Arows = []
    y = []

    for A, c0 in samples:
        base = mat_vec(A, Sres)
        for row, ci, bi in zip(A, c0, base):
            diff = ZZ(ci) - ZZ(bi)
            if diff % r != 0:
                return None
            Arows.append(row)
            y.append(diff // r)

    best = None
    m = len(y)

    # brute force tối đa 2^16 = 65536, nhẹ
    for mask in range(1 << len(free)):
        h = [ZZ(0)] * TARGET_N
        for bit, idx in enumerate(free):
            if (mask >> bit) & 1:
                h[idx] = ZZ(1)

        pred = []
        maxabs = 0
        norm = ZZ(0)

        for row, yi in zip(Arows, y):
            val = sum(ZZ(row[j]) * h[j] for j in range(TARGET_N))
            ei = ZZ(yi) - ZZ(val)
            ae = abs(ei)
            if ae > maxabs:
                maxabs = ae
            norm += ei * ei

        if best is None or (maxabs, norm) < (best[0], best[1]):
            best = (maxabs, norm, h)

    if best is None:
        return None

    maxabs, norm, h = best
    S = [ZZ(Sres[i]) + ZZ(r) * ZZ(h[i]) for i in range(TARGET_N)]

    print(f"[+] exact S lift for p={p}: free_bits={len(free)}, noise_max={maxabs}, noise_norm={norm}")
    if maxabs > 25:
        print("[!] lift noise looks too large; probably wrong p / unlucky sample")
        return None

    return S

def poly_relation_delta(S0, S1, b0, b1, p):
    M1 = Matrix(ZZ, negacyclic_matrix(S1))
    M0 = Matrix(ZZ, negacyclic_matrix(S0))
    x0 = vector(ZZ, b0)
    x1 = vector(ZZ, b1)
    d = M1 * x0 - M0 * x1
    return [center_mod(ZZ(v), p) for v in d]

def find_B_relations(S, p):
    S0 = S[:AUX_N]
    S1 = S[AUX_N:]

    M1 = negacyclic_matrix(S1)
    M0 = negacyclic_matrix(S0)

    M = []
    for i in range(AUX_N):
        row = []
        for x in M1[i]:
            row.append(center_mod(x, p))
        for x in M0[i]:
            row.append(center_mod(-x, p))
        M.append(row)

    candidates = []
    seen = set()

    for scale in [20, 50, 100, 200, 500, 1000, 2000]:
        rows = []

        for j in range(16):
            row = [ZZ(0)] * 24
            row[j] = ZZ(scale)
            for i in range(8):
                row[16 + i] = ZZ(M[i][j])
            rows.append(row)

        for i in range(8):
            row = [ZZ(0)] * 24
            row[16 + i] = ZZ(p)
            rows.append(row)

        L = Matrix(ZZ, rows)
        try:
            red = L.LLL()
        except Exception:
            continue

        for v in red.rows():
            xs = []
            good = True
            for j in range(16):
                if ZZ(v[j]) % scale != 0:
                    good = False
                    break
                xs.append(ZZ(v[j]) // scale)

            if not good:
                continue
            if not all(x in (-1, 0, 1) for x in xs):
                continue
            if all(x == 0 for x in xs):
                continue

            b0 = xs[:8]
            b1 = xs[8:]
            if all(x == 0 for x in b0) or all(x == 0 for x in b1):
                continue

            d = poly_relation_delta(S0, S1, b0, b1, p)
            if max(abs(x) for x in d) > 300:
                continue

            for bb0, bb1 in [(b0, b1), ([-x for x in b0], [-x for x in b1])]:
                key = tuple(bb0 + bb1)
                if key not in seen:
                    seen.add(key)
                    candidates.append((bb0, bb1))
                    print("[+] B relation candidate:", bb0, bb1, "delta_max=", max(abs(x) for x in d))

    return candidates

def solve_bounded_K(R, c, k0, k1, B):
    eqs = [list(map(ZZ, row)) for row in R.rows()]
    rhs = [ZZ(x) for x in c]

    e0 = [ZZ(0)] * 16
    e1 = [ZZ(0)] * 16
    e0[0] = ZZ(1)
    e1[1] = ZZ(1)

    eqs += [e0, e1]
    rhs += [ZZ(k0), ZZ(k1)]

    M = Matrix(QQ, eqs)
    aug = M.augment(vector(QQ, rhs))
    rr = aug.rref()

    pivots = []
    rows = []

    for i in range(rr.nrows()):
        piv = None
        for j in range(16):
            if rr[i, j] != 0:
                piv = j
                break
        if piv is None:
            if rr[i, 16] != 0:
                return []
            continue
        pivots.append(piv)
        rows.append(i)

    free = [j for j in range(16) if j not in pivots]
    if len(free) > 8:
        return []

    out = []

    for vals in itertools.product(range(-B, B + 1), repeat=len(free)):
        K = [None] * 16

        for j, val in zip(free, vals):
            K[j] = ZZ(val)

        ok = True
        for row_i, piv in zip(rows, pivots):
            val = rr[row_i, 16]
            for j in free:
                val -= rr[row_i, j] * K[j]

            if val.denominator() != 1:
                ok = False
                break

            val = ZZ(val)
            if abs(val) > B:
                ok = False
                break

            K[piv] = val

        if ok and all(x is not None and abs(x) <= B for x in K):
            out.append(K)

    return out

def decrypt_flag(enc_hex, t_signed):
    key = b""
    for c in t_signed:
        key += int(c).to_bytes(8, "little", signed=True)

    ct = bytes.fromhex(enc_hex)
    raw = bytes([ct[i] ^ key[i % len(key)] for i in range(len(ct))])

    try:
        body = raw.decode("ascii")
    except Exception:
        body = raw.decode("ascii", errors="replace")

    clean = re.sub(r"[0-9a-f]+$", "", body)
    return body, f"HCMUS-CTF{{{clean}}}"

def clean_body(body):
    return re.sub(r"[0-9a-f]+$", "", body)

def plausible_body(body):
    clean = clean_body(body)

    allowed = set(string.ascii_letters + string.digits + "_-?!")
    if len(clean) < 12:
        return False
    if any(ch not in allowed for ch in clean):
        return False

    # tránh các false-positive kiểu ?, hoặc dấu quote bị sai
    if "," in clean or '"' in clean or "'" in clean:
        return False

    return True

def closest_lattice_vector(gens, target):
    """
    Lattice generated by rows in gens.
    Return closest lattice vector to target.
    Works in Sage; tries fpylll first, then Sage IntegerLattice fallback.
    """
    M = Matrix(ZZ, gens)

    # Convert generating set to an actual row basis of the same lattice.
    H = M.hermite_form()
    rows = []
    for i in range(H.nrows()):
        row = [ZZ(x) for x in H.row(i)]
        if any(x != 0 for x in row):
            rows.append(row)

    if not rows:
        raise ValueError("empty lattice basis")

    # fpylll is usually bundled with Sage and is fast for this 16-dim CVP.
    try:
        from fpylll import IntegerMatrix, LLL, CVP

        B = IntegerMatrix(len(rows), len(rows[0]))
        for i, row in enumerate(rows):
            for j, x in enumerate(row):
                B[i, j] = int(x)

        LLL.reduction(B)
        cv = CVP.closest_vector(B, tuple(int(x) for x in target))
        return vector(ZZ, list(cv))

    except Exception as e:
        print("[!] fpylll CVP fallback:", repr(e))
        from sage.modules.free_module_integer import IntegerLattice

        L = IntegerLattice(Matrix(ZZ, rows), lll_reduce=True)
        return vector(ZZ, L.closest_vector(vector(ZZ, target)))


def recover_T_and_flag(S, p, b0, b1, enc_hex, k0, k1):
    """
    Fast replacement:
    Given candidate b0,b1, solve S = A*T + K mod p by CVP.
    No brute force K.
    """
    A = negacyclic_matrix(b0) + negacyclic_matrix(b1)
    Mmod = Matrix(GF(p), A)

    if Mmod.rank() < 8:
        return None

    # L = { A*T + p*z } inside Z^16.
    # Basis generators are 8 columns of A plus p*e_i.
    gens = []
    for j in range(8):
        gens.append([ZZ(A[i][j]) for i in range(16)])

    for i in range(16):
        row = [ZZ(0)] * 16
        row[i] = ZZ(p)
        gens.append(row)

    # T signed range after reducing original [2^59, 2^60] modulo p.
    lo = ZZ(2**59) - ZZ(p)
    hi = ZZ(2**60) - ZZ(p)

    # Try both representatives; centered sometimes helps CVP.
    targets = [
        [ZZ(x) for x in S],
        [center_mod(ZZ(x), p) for x in S],
    ]

    best = None

    for target in targets:
        try:
            v = closest_lattice_vector(gens, target)
        except Exception as e:
            print("[!] CVP failed:", repr(e))
            continue

        # K = S - v mod p, centered.
        K = [center_mod(ZZ(S[i]) - ZZ(v[i]), p) for i in range(16)]
        kmax = max(abs(x) for x in K)
        knorm = sum(x * x for x in K)

        # Actual K is Dgg sigma=2, usually very small.
        if kmax > 30:
            continue

        # Free hint from CHALLENGE gives K[0], K[1].
        if K[0] != k0 or K[1] != k1:
            continue

        rhs = vector(GF(p), [ZZ(v[i]) % p for i in range(16)])

        try:
            sol = Mmod.solve_right(rhs)
        except Exception:
            continue

        t = [center_mod(ZZ(x), p) for x in sol]

        if not all(lo <= x <= hi for x in t):
            continue
        if not all(t[i] <= t[i + 1] for i in range(7)):
            continue

        # Revalidate directly.
        K2 = []
        ok = True
        for i in range(16):
            pred = sum(ZZ(A[i][j]) * ZZ(t[j]) for j in range(8))
            ki = center_mod(ZZ(S[i]) - pred, p)
            K2.append(ki)
            if abs(ki) > 30:
                ok = False
                break

        if not ok:
            continue
        if K2[0] != k0 or K2[1] != k1:
            continue

        body, flag = decrypt_flag(enc_hex, t)

        print("[+] p =", p)
        print("[+] b0 =", b0)
        print("[+] b1 =", b1)
        print("[+] T  =", t)
        print("[+] K  =", K2)
        print("[+] K max/norm =", max(abs(x) for x in K2), sum(x*x for x in K2))
        print("[+] raw body =", body)
        print("[+] flag =", flag)

        if plausible_body(body):
            return flag

        # Keep printable-ish fallback in case flag format check is too strict.
        score = -kmax - knorm
        if best is None or score > best[0]:
            best = (score, flag, body)

    if best is not None:
        print("[?] best fallback raw body =", best[2])
        print("[?] best fallback flag =", best[1])
        print("[!] fallback is not trusted, continue searching")
    return None

def one_try_flag2(host, port, aux_qs):
    sock = socket.create_connection((host, port), timeout=5)
    recv_until_regex(sock, r"Funny Helicopter|===", timeout=2)

    # BÀI 2: PARAMS trước để lấy encrypted_flag_2
    sock.sendall(b"PARAMS\n")
    params = recv_until_regex(sock, r"Encrypted flag:\s*[0-9a-fA-F]+", timeout=5)

    Q = parse_int_line("q", params)
    q0 = parse_int_line("q0", params)
    enc_hex = re.search(r"Encrypted flag:\s*([0-9a-fA-F]+)", params).group(1)

    # 16 số 0 để plaintext polynomial là zero
    sock.sendall(("CHALLENGE 10 " + " ".join(["0"] * 16) + "\n").encode())
    chall = recv_until_regex(sock, r"E\[1\]:\s*-?\d+", timeout=8)
    sock.close()

    r = parse_int_line("r", chall)
    k0 = parse_int_line("E[0]", chall)
    k1 = parse_int_line("E[1]", chall)

    print("[+] Q target =", Q)
    print("[+] q0 =", q0)
    print("[+] r =", r)
    print("[+] known K[0], K[1] =", k0, k1)

    if r <= max(aux_qs) // 2:
        print("[!] r not large enough for easy binary lift; retry")
        return None

    samples = parse_samples(chall, Q)
    Sres = recover_S_mod_r(samples, r)
    if Sres is None:
        return None

    for p in aux_qs:
        if p <= r:
            # vẫn có thể xảy ra p hơi lớn hơn q0; nếu p <= r thì lift duy nhất,
            # nhưng T/S range của bài này thường p > r. Không skip cứng.
            pass

        S = recover_exact_S_from_residue(samples, Sres, r, p)
        if S is None:
            continue

        print("[+] S exact candidate:", S)

        B_cands = find_B_relations(S, p)
        if not B_cands:
            print("[!] no B relation found for p", p)
            continue

        for b0, b1 in B_cands:
            flag = recover_T_and_flag(S, p, b0, b1, enc_hex, k0, k1)
            if flag is not None:
                return flag

    return None

def main():
    host, port = HOST, PORT

    import sys
    if len(sys.argv) >= 2:
        host = sys.argv[1]
    if len(sys.argv) >= 3:
        port = int(sys.argv[2])

    aux_qs = get_aux_q_candidates(host, port)

    for attempt in range(1, 40):
        print("=" * 70)
        print(f"[*] flag2 attempt {attempt}")

        try:
            flag = one_try_flag2(host, port, aux_qs)
            if flag:
                print("[+] FINAL FLAG2 =", flag)
                return
        except Exception as e:
            print("[!] attempt error:", repr(e))

    print("[!] failed; rerun script or increase attempts")

if __name__ == "__main__":
    main()