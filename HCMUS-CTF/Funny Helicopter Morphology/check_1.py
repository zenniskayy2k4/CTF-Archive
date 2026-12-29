#!/usr/bin/env sage
from sage.all import *
import socket, re, time, itertools, string

N = 8
HOST = "chall.blackpinker.com"
PORT = 20545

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

def parse_vec(name, text):
    m = re.search(rf"{name}:\s*\[([^\]]+)\]", text)
    if not m:
        raise ValueError(f"Missing {name}")
    return [ZZ(x.strip()) for x in m.group(1).split(",")]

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

def signed_ternary_from_crt(v):
    return [ZZ(0) if x == 0 else ZZ(1) if x == 1 else ZZ(-1) for x in v]

def negacyclic_matrix(b):
    A = []
    for j in range(N):
        row = []
        for col in range(N):
            idx = j - col
            row.append(ZZ(b[idx]) if idx >= 0 else ZZ(-b[idx + N]))
        A.append(row)
    return A

def decrypt_raw(enc_hex, t_signed):
    key = b""
    for c in t_signed:
        key += int(c).to_bytes(8, "little", signed=True)
    ct = bytes.fromhex(enc_hex)
    return bytes([ct[i] ^ key[i % len(key)] for i in range(len(ct))])

def clean_flag_from_raw(raw):
    if isinstance(raw, (bytes, bytearray)):
        s = raw.decode("ascii", errors="ignore")
    else:
        s = str(raw)
    clean = re.sub(r"[0-9a-f]+$", "", s)
    return f"HCMUS-CTF{{{clean}}}", s

def leet_norm(s):
    table = str.maketrans({
        "4": "a",
        "1": "i",
        "0": "o",
        "3": "e",
        "5": "s",
        "7": "t",
        "8": "b",
    })
    return s.lower().translate(table)

def flag_score(raw, K=None):
    clean = re.sub(r"[0-9a-f]+$", "", raw)

    allowed = set(string.ascii_letters + string.digits + "_-?!")
    if len(clean) < 12:
        return -10**9
    if any(ch not in allowed for ch in clean):
        return -10**9

    norm = leet_norm(clean)
    score = 0

    # structure
    score += 10 * clean.count("-")
    score += 20 * clean.count("?")

    # common fragments trong bài này
    for w in [
        "lattice", "brute", "how", "long", "take",
        "with", "what", "ortho", "idea", "another",
    ]:
        if w in norm:
            score += 200

    # penalize các typo false-positive đã gặp
    for bad in ["loig", "madh", '?,', 'ortho"', '"lattice']:
        if bad in norm or bad in clean:
            score -= 1000

    # bonus nhỏ cho các fragment đúng dạng leet
    for good in ["How-Long", "m4CH", "t4k3", "l4ttice?-w1th", "ortho-l4tt1c3"]:
        if good in clean:
            score += 500

    if K is not None:
        score -= int(sum(int(x) * int(x) for x in K) // 20)

    return score

def score_raw(raw, norm):
    try:
        s = raw.decode("ascii")
    except Exception:
        return -10**9

    clean = re.sub(rb"[0-9a-f]+$", b"", raw)
    allowed = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-?!")
    if len(clean) < 12 or any(c not in allowed for c in clean):
        return -10**8

    text = clean.decode("ascii")
    normtxt = text.lower().translate(str.maketrans({
        "4": "a", "1": "i", "0": "o", "3": "e", "5": "s", "7": "t", "8": "b",
    }))

    score = 1000 + 5 * len(clean) - norm
    for w, pts in [
        ("lattice", 200), ("brute", 120), ("how", 80), ("long", 80),
        ("take", 80), ("did", 50), ("or", 50), ("to", 30), ("it", 30),
    ]:
        if w in normtxt:
            score += pts

    if text.startswith("l4tt1ce"):
        score += 100
    if "-or-" in text:
        score += 40
    if "How-Long" in text:
        score += 100
    if "t4k3?" in text:
        score += 80
    if "Loog" in text:
        score -= 80

    return score

def solve_bounded_K(R, c, k0, k1, B):
    eqs = [list(row) for row in R.rows()]
    rhs = list(c)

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
    if len(free) > 7:
        return []

    out = []
    for vals in itertools.product(range(-B, B + 1), repeat=len(free)):
        K = [None] * 16
        for j, v in zip(free, vals):
            K[j] = ZZ(v)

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

def recover(A, s, enc_hex, q_candidates, k0, k1):
    Azz = Matrix(ZZ, A)
    R = Azz.left_kernel().basis_matrix().LLL()

    best = None
    candidates = []
    BMAX = 8

    for q in q_candidates:
        if any(x >= q for x in s):
            continue

        c = []
        possible = True
        for row in R.rows():
            ci = center_mod(sum(row[i] * s[i] for i in range(16)), q)
            if abs(ci) > BMAX * sum(abs(x) for x in row):
                possible = False
                break
            c.append(ci)

        if not possible:
            continue

        lo = ZZ(2**59) - q
        hi = ZZ(2**60) - q
        F = GF(q)
        M = Matrix(F, A)

        for B in range(3, BMAX + 1):
            K_list = solve_bounded_K(R, c, k0, k1, B)
            print(f"[*] q={q}, B={B}, K candidates={len(K_list)}")

            for K in K_list:
                try:
                    rhs = vector(F, [(s[i] - K[i]) % q for i in range(16)])
                    sol = M.solve_right(rhs)
                except Exception:
                    continue

                t = [center_mod(ZZ(x), q) for x in sol]
                if not all(lo <= x <= hi for x in t):
                    continue
                if not all(t[i] <= t[i + 1] for i in range(N - 1)):
                    continue

                raw_b = decrypt_raw(enc_hex, t)
                raw_s = raw_b.decode("ascii", errors="ignore")
                norm = sum(x*x for x in K)

                sc = flag_score(raw_s, K)
                if sc <= -10**8:
                    continue

                cand = (sc, q, B, norm, raw_s, t, K)
                candidates.append(cand)

                if best is None or sc > best[0]:
                    best = cand

    if best:
        candidates.sort(reverse=True, key=lambda x: x[0])
        print("[+] top candidates:")
        for sc, q, B, norm, raw_s, t, K in candidates[:10]:
            flag, _ = clean_flag_from_raw(raw_s)
            print("score =", sc, "q =", q, "B =", B, "Knorm =", norm)
            print("raw   =", raw_s)
            print("flag  =", flag)
            print()

        flag, raw_s = clean_flag_from_raw(best[4])
        print("[+] best raw =", raw_s)
        print("[+] final flag =", flag)
        return True

    return False

def one_try(host, port):
    sock = socket.create_connection((host, port))

    banner = recv_until_regex(sock, r"Funny Helicopter|===", timeout=2.0)
    print(banner)

    # Important: EVALSUM trước PARAMS, nếu PARAMS trước thì server chặn EVALSUM.
    sock.sendall(b"EVALSUM\n")
    evalsum = recv_until_regex(sock, r"S1:\s*\[[^\]]+\]", timeout=5.0)

    sock.sendall(b"PARAMS\n")
    params = recv_until_regex(sock, r"Encrypted flag:\s*[0-9a-fA-F]+", timeout=5.0)

    sock.sendall(b"CHALLENGE 1 0\n")
    chall = recv_until_regex(sock, r"E\[1\]:\s*-?\d+", timeout=5.0)
    sock.close()

    B0 = parse_vec("B0", evalsum)
    S0 = parse_vec("S0", evalsum)
    B1 = parse_vec("B1", evalsum)
    S1 = parse_vec("S1", evalsum)

    enc_hex = re.search(r"Encrypted flag:\s*([0-9a-fA-F]+)", params).group(1)
    k0 = parse_int_line("E[0]", chall)
    k1 = parse_int_line("E[1]", chall)

    big = [x for x in B0 + B1 if x not in (0, 1)]
    if not big:
        return False

    Q_aux = ZZ(big[0]) + 1
    q_candidates = []
    for p, e in factor(Q_aux):
        q_candidates += [ZZ(p)] * e

    b0 = signed_ternary_from_crt(B0)
    b1 = signed_ternary_from_crt(B1)
    A = negacyclic_matrix(b0) + negacyclic_matrix(b1)
    s = [ZZ(x) for x in S0 + S1]

    print("[+] known K[0], K[1] =", k0, k1)
    print("[+] q candidates =", q_candidates)

    return recover(A, s, enc_hex, q_candidates, k0, k1)

def main():
    host, port = HOST, PORT
    import sys
    if len(sys.argv) == 3:
        host, port = sys.argv[1], int(sys.argv[2])

    for attempt in range(10):
        print(f"[*] attempt {attempt + 1}")
        if one_try(host, port):
            return

    print("[!] failed")

if __name__ == "__main__":
    main()