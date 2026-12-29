#!/usr/bin/env sage
from sage.all import *
import socket, re, sys, time, random

N = 32


def recv_until(sock, pattern, timeout=60):
    sock.settimeout(float(0.2))
    data = b""
    end = time.time() + float(timeout)
    while time.time() < end:
        try:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
            txt = data.decode(errors="replace")
            if re.search(pattern, txt, re.S):
                return txt
        except socket.timeout:
            pass
    return data.decode(errors="replace")


def parse_int(name, text):
    m = re.search(rf"{re.escape(name)}:\s*([0-9]+)", text)
    if not m:
        raise ValueError("missing " + name)
    return ZZ(m.group(1))


def parse_hex(name, text):
    m = re.search(rf"{re.escape(name)}:\s*([0-9a-fA-F]+)", text)
    if not m:
        raise ValueError("missing " + name)
    return m.group(1)


def parse_vec(name, text):
    m = re.search(rf"{re.escape(name)}:\s*\[([^\]]+)\]", text, re.S)
    if not m:
        raise ValueError("missing " + name)
    return [ZZ(x.strip()) for x in m.group(1).split(',') if x.strip()]


def parse_samples(text):
    samples = []
    for part in re.split(r"SAMPLE\s+\d+\s*", text)[1:]:
        m1 = re.search(r"C1:\s*\[([^\]]+)\]", part, re.S)
        m0 = re.search(r"C0:\s*\[([^\]]+)\]", part, re.S)
        if not m1 or not m0:
            continue
        c1 = [ZZ(x.strip()) for x in m1.group(1).split(',') if x.strip()]
        c0 = [ZZ(x.strip()) for x in m0.group(1).split(',') if x.strip()]
        samples.append((c1, c0))
    return samples


def center_mod(x, q):
    x = ZZ(x) % q
    if x > q // 2:
        x -= q
    return ZZ(x)


def center_vec(v, q):
    return [center_mod(x, q) for x in v]


def conv_negacyclic(a, b):
    n = len(a)
    out = [ZZ(0)] * n
    for i in range(n):
        ai = ZZ(a[i])
        if ai == 0:
            continue
        for j in range(n):
            k = i + j
            val = ai * ZZ(b[j])
            if k >= n:
                out[k - n] -= val
            else:
                out[k] += val
    return out


def negacyclic_matrix(poly, n):
    A = []
    for row in range(n):
        line = []
        for col in range(n):
            idx = row - col
            if idx >= 0:
                line.append(ZZ(poly[idx]))
            else:
                line.append(ZZ(-poly[idx + n]))
        A.append(line)
    return A


def build_lwe(q, otp, samples):
    A_rows = []
    b_vals = []
    for c1, c0 in samples:
        a = center_vec(c1, q)
        A = negacyclic_matrix(a, N)
        aotp = conv_negacyclic(a, otp)
        for i in range(N):
            # c0 - a*otp = a*s_aux + e*r (mod q)
            b_vals.append((ZZ(c0[i]) - ZZ(aotp[i])) % q)
            A_rows.append(A[i])
    return A_rows, b_vals


def solve_from_close(A, close, q, n=N, pivots=800):
    m = len(A)
    for _ in range(pivots):
        rows = sorted(random.sample(range(m), n))
        Mz = Matrix(ZZ, [A[i] for i in rows])
        d = ZZ(Mz.det())
        if d == 0 or gcd(d, q) != 1:
            continue
        M = Matrix(Zmod(q), [A[i] for i in rows])
        rhs = vector(Zmod(q), [ZZ(close[i]) % q for i in rows])
        try:
            sol = M.solve_right(rhs)
        except Exception:
            continue
        return [ZZ(x) % q for x in sol]
    return None


def validate_secret(S, A_rows, b_vals, q, r, verbose=True):
    good = 0
    worst_res = ZZ(0)
    worst_e = ZZ(0)
    not_div = 0
    for row, bv in zip(A_rows, b_vals):
        pred = sum(ZZ(row[j]) * ZZ(S[j]) for j in range(N))
        res = center_mod(ZZ(bv) - pred, q)
        worst_res = max(worst_res, abs(res))
        if res % r != 0:
            not_div += 1
            continue
        ev = abs(res // r)
        worst_e = max(worst_e, ev)
        if ev <= 200:
            good += 1
    centered = [center_mod(x, q) for x in S]
    shape_bits = max(abs(x) for x in centered).nbits()
    if verbose:
        print(f"    validate exact good={good}/{len(A_rows)} not_div={not_div} worst_res={worst_res} worst_e={worst_e} shape_bits={shape_bits}")
    return good == len(A_rows) and not_div == 0 and shape_bits <= 205, centered


def embedding_bdd(A_rows, b_vals, q, r, n=N, m_select=96, tries=60, pivots=800):
    total = len(A_rows)
    m_select = min(int(m_select), total)
    if m_select < n:
        return None, None

    # Try a few embedding constants. Correct vector has tail about ||e*r||.
    M_values = [ZZ(max(1, int(r))) * c for c in [4, 8, 16, 32, 64, 128, 256]]

    for tr in range(tries):
        if tr == 0:
            idx = list(range(m_select))
        else:
            idx = sorted(random.sample(range(total), m_select))
        A = [A_rows[i] for i in idx]
        b = [ZZ(b_vals[i]) % q for i in idx]
        m = len(A)

        for M in M_values:
            print(f"[*] embedding try={tr+1}/{tries}, m={m}, M={M}")
            B = Matrix(ZZ, n + m + 1, m + 1)
            for j in range(n):
                for i in range(m):
                    B[j, i] = ZZ(A[i][j])
            for i in range(m):
                B[n + i, i] = q
            for i in range(m):
                B[n + m, i] = ZZ(b[i])
            B[n + m, m] = M

            try:
                R = B.LLL()
            except Exception as e:
                print("    LLL error:", e)
                continue

            for rid in range(R.nrows()):
                row = [ZZ(x) for x in R.row(rid)]
                last = row[-1]
                if abs(last) != M:
                    continue
                sign = last // M
                close = [(ZZ(b[i]) - sign * row[i]) % q for i in range(m)]
                S = solve_from_close(A, close, q, n=n, pivots=pivots)
                if S is None:
                    continue
                ok, centered = validate_secret(S, A_rows, b_vals, q, r, verbose=True)
                if ok:
                    return S, centered
    return None, None


def one_try(host, port, num_samples=10):
    sock = socket.create_connection((host, int(port)))
    banner = recv_until(sock, r"Funny Helicopter|===", timeout=5)
    print("[banner]")
    print(banner)

    sock.sendall(b"PARAMS\n")
    params = recv_until(sock, r"OTP:\s*\[[^\]]+\]", timeout=20)
    print("[params head]")
    print(params[:900] + ("..." if len(params) > 900 else ""))

    n = int(parse_int("n", params))
    if n != N:
        raise ValueError(f"unexpected n={n}; script assumes {N}")
    q = parse_int("q", params)
    q0 = parse_int("q0", params)
    enc = parse_hex("Encrypted flag", params)
    otp = parse_vec("OTP", params)
    print("[+] q =", q)
    print("[+] q0 =", q0)
    print("[+] enc =", enc)
    print("[+] otp len =", len(otp))

    cmd = "CHALLENGE %d " % num_samples + " ".join(["0"] * N) + "\n"
    sock.sendall(cmd.encode())
    chall = recv_until(sock, rf"SAMPLE\s+{num_samples-1}.*C0:\s*\[[^\]]+\]", timeout=180)
    sock.close()

    print("[challenge head]")
    print(chall[:1000] + ("..." if len(chall) > 1000 else ""))
    print("[challenge len]", len(chall))
    if "r:" not in chall:
        print("[!] no r in challenge")
        return False

    r = parse_int("r", chall)
    samples = parse_samples(chall)
    print("[+] r =", r)
    print("[+] samples =", len(samples))
    if len(samples) != num_samples:
        print("[!] sample count mismatch")
        return False

    A_rows, b_vals = build_lwe(q, otp, samples)
    S, centered = embedding_bdd(A_rows, b_vals, q, r, n=N, m_select=min(96, len(A_rows)), tries=60, pivots=800)
    if S is None:
        print("[!] exact recovery failed on this connection")
        return False

    print("[+] EXACT s_aux recovered")
    print("[+] centered maxbit =", max(abs(x) for x in centered).nbits())
    print("[+] s_aux_centered =", centered)

    with open("recovered_exact.txt", "w") as f:
        f.write("q = " + str(q) + "\n")
        f.write("q0 = " + str(q0) + "\n")
        f.write("r = " + str(r) + "\n")
        f.write("enc = " + enc + "\n")
        f.write("otp = " + repr([int(x) for x in otp]) + "\n")
        f.write("s_aux = " + repr([int(x) for x in S]) + "\n")
        f.write("s_aux_centered = " + repr([int(x) for x in centered]) + "\n")
    print("[+] saved recovered_exact.txt")
    return True


def main():
    if len(sys.argv) < 3:
        print(f"Usage: sage {sys.argv[0]} HOST PORT [samples]")
        sys.exit(1)
    host = sys.argv[1]
    port = int(sys.argv[2])
    samples = int(sys.argv[3]) if len(sys.argv) >= 4 else 10
    if samples > 10:
        print("[!] server usually limits CHALLENGE to <=10; using 10")
        samples = 10
    for attempt in range(50):
        print("========== attempt", attempt + 1, "==========")
        if one_try(host, port, samples):
            return
    print("[!] no successful attempt")

if __name__ == "__main__":
    main()
