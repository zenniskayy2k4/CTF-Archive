#!/usr/bin/env sage
from sage.all import *
import socket
import re
import sys
import time
import random

N = 32
DEFAULT_SAMPLES = 50

def recv_until(sock, pattern, timeout=None):
    if timeout is None:
        timeout = 8

    timeout = float(timeout)
    sock.settimeout(float(0.2))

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

def parse_int(name, text):
    m = re.search(rf"{re.escape(name)}:\s*([0-9]+)", text)
    if not m:
        raise ValueError(f"missing {name}")
    return ZZ(m.group(1))

def parse_hex(name, text):
    m = re.search(rf"{re.escape(name)}:\s*([0-9a-fA-F]+)", text)
    if not m:
        raise ValueError(f"missing {name}")
    return m.group(1)

def parse_vec(name, text):
    m = re.search(rf"{re.escape(name)}:\s*\[([^\]]+)\]", text)
    if not m:
        raise ValueError(f"missing {name}")
    return [ZZ(x.strip()) for x in m.group(1).split(",")]

def parse_samples(text):
    samples = []
    parts = re.split(r"SAMPLE\s+\d+\s*", text)
    for part in parts[1:]:
        c1m = re.search(r"C1:\s*\[([^\]]+)\]", part, re.S)
        c0m = re.search(r"C0:\s*\[([^\]]+)\]", part, re.S)
        if not c1m or not c0m:
            continue
        c1 = [ZZ(x.strip()) for x in c1m.group(1).split(",")]
        c0 = [ZZ(x.strip()) for x in c0m.group(1).split(",")]
        samples.append((c1, c0))
    return samples

def center_mod(x, q):
    x = ZZ(x) % q
    if x > q // 2:
        x -= q
    return ZZ(x)

def center_vec(v, q):
    return [center_mod(x, q) for x in v]

def negacyclic_matrix(poly, n, q):
    """
    Matrix A sao cho A*s = poly*s trong Z[x]/(x^n+1).
    poly đang là hệ số mod q, cần center về -1/0/1.
    """
    a = center_vec(poly, q)
    A = []
    for row in range(n):
        line = []
        for col in range(n):
            idx = row - col
            if idx >= 0:
                line.append(ZZ(a[idx]))
            else:
                line.append(ZZ(-a[idx + n]))
        A.append(line)
    return A

def conv_negacyclic(a, b, q=None):
    n = len(a)
    out = [ZZ(0)] * n
    for i in range(n):
        for j in range(n):
            k = i + j
            val = ZZ(a[i]) * ZZ(b[j])
            if k >= n:
                out[k - n] -= val
            else:
                out[k] += val
    if q is not None:
        out = [ZZ(x) % q for x in out]
    return out

def babai_nearest_plane(B, target, prec=512):
    """
    Babai nearest plane với precision cao.
    q của part 3 rất lớn, RR mặc định 53-bit dễ sai.
    """
    RF = RealField(prec)
    B = Matrix(ZZ, B)
    target = vector(RF, [RF(x) for x in target])
    rows = [vector(RF, B[i]) for i in range(B.nrows())]

    G = []
    for i, v in enumerate(rows):
        w = vector(RF, v)
        for j in range(i):
            denom = G[j].dot_product(G[j])
            if denom != 0:
                mu = v.dot_product(G[j]) / denom
                w -= mu * G[j]
        G.append(w)

    coeff = [ZZ(0)] * len(rows)
    y = vector(RF, target)

    for i in reversed(range(len(rows))):
        denom = G[i].dot_product(G[i])
        if denom == 0:
            continue
        c = y.dot_product(G[i]) / denom
        z = ZZ(c.round())
        coeff[i] = z
        y -= z * rows[i]

    close = vector(ZZ, [0] * B.ncols())
    for i, z in enumerate(coeff):
        if z:
            close += z * vector(ZZ, B[i])
    return close

def qary_bdd_recover(A_rows, b_vals, q, r, n=32, m_select=72, tries=20):
    """
    Recover secret s từ b = A*s + small_error mod q.
    Dùng lattice L = {A*s + q*z}.
    """
    total = len(A_rows)
    idx_all = list(range(total))
    m_select = min(int(m_select), total)
    if m_select < n:
        print(f"[!] not enough equations: m_select={m_select}, n={n}")
        return None

    for attempt in range(tries):
        if attempt == 0:
            idx = idx_all[:m_select]
        else:
            idx = sorted(random.sample(idx_all, m_select))

        A = [A_rows[i] for i in idx]
        b = [ZZ(b_vals[i]) % q for i in idx]
        m = len(A)

        # basis hàng trong Z^m:
        # 32 row đầu là column của A, m row sau là q*I.
        G = Matrix(ZZ, n + m, m)

        for col in range(n):
            for row in range(m):
                G[col, row] = ZZ(A[row][col])

        for i in range(m):
            G[n + i, i] = q

        print(f"[*] LLL/Babai attempt {attempt+1}, dim={m}")
        Bred = G.LLL()

        close = babai_nearest_plane(Bred, vector(ZZ, b), prec=512)
        err = [center_mod(ZZ(b[i]) - ZZ(close[i]), q) for i in range(m)]

        maxerr = max(abs(x) for x in err)
        div_ok = sum(1 for x in err if x % r == 0)

        print(f"    maxerr={maxerr}, divisible_by_r={div_ok}/{m}")

        # e*r, e sigma=2 nên thường nhỏ. Cho rộng một chút.
        if maxerr > 80 * r:
            continue

        # Tìm pivot 32x32 invertible modulo q.
        for _pivot_try in range(300):
            rows = sorted(random.sample(range(m), n))
            Mz = Matrix(ZZ, [A[i] for i in rows])
            det = ZZ(Mz.det())
            if det == 0 or gcd(det, q) != 1:
                continue

            M = Matrix(Zmod(q), [A[i] for i in rows])
            rhs = vector(Zmod(q), [ZZ(close[i]) % q for i in rows])

            try:
                sol = M.solve_right(rhs)
            except Exception:
                continue

            s = [ZZ(x) % q for x in sol]

            # validate trên toàn bộ equations.
            good = 0
            worst = ZZ(0)
            for row, bv in zip(A_rows, b_vals):
                pred = sum(ZZ(row[j]) * s[j] for j in range(n))
                e = center_mod(ZZ(bv) - pred, q)
                worst = max(worst, abs(e))
                if abs(e) <= 100 * r:
                    good += 1

            print(f"    validate good={good}/{len(A_rows)}, worst={worst}")

            if good > int(0.95 * len(A_rows)):
                return s

    return None

def build_lwe_from_challenge(q, otp, samples, r):
    A_rows = []
    b_vals = []

    # plaintext chọn toàn 0, nên m_poly = 0.
    for c1, c0 in samples:
        A = negacyclic_matrix(c1, N, q)

        # b = C0 - a*OTP
        aotp = conv_negacyclic(center_vec(c1, q), otp, q)

        b = []
        for i in range(N):
            b.append((ZZ(c0[i]) - ZZ(aotp[i])) % q)

        A_rows.extend(A)
        b_vals.extend(b)

    return A_rows, b_vals

def one_try(host, port):
    sock = socket.create_connection((host, port))

    banner = recv_until(sock, r"Funny Helicopter|===", timeout=2.0)
    print("[banner]")
    print(banner)

    sock.sendall(b"PARAMS\n")
    params = recv_until(sock, r"OTP:\s*\[[^\]]+\]", timeout=5.0)

    print("[params]")
    print(params[:1000] + ("..." if len(params) > 1000 else ""))

    n_param = int(parse_int("n", params))
    q = parse_int("q", params)
    q0 = parse_int("q0", params)
    enc = parse_hex("Encrypted flag", params)
    otp = parse_vec("OTP", params)

    global N
    if n_param != N:
        print(f"[!] N in script = {N}, server n = {n_param}; using server n")
        N = n_param

    print("[+] n =", N)
    print("[+] q =", q)
    print("[+] q0 =", q0)
    print("[+] encrypted flag =", enc)
    print("[+] OTP length =", len(otp))

    NUM_SAMPLES = 8

    cmd = "CHALLENGE %d " % NUM_SAMPLES + " ".join(["0"] * N) + "\n"
    sock.sendall(cmd.encode())

    # Server chỉ gửi sau khi tính xong toàn bộ sample, nên timeout phải rộng.
    chall = recv_until(sock, rf"SAMPLE\s+{NUM_SAMPLES - 1}.*C0:\s*\[[^\]]+\]", timeout=60)

    print("[challenge head]")
    print(chall[:1500])
    print("[challenge length]", len(chall))

    if "r:" not in chall:
        print("[!] CHALLENGE did not return r. Raw response:")
        print(chall[:3000])
        sock.close()
        return False

    sock.close()

    r = parse_int("r", chall)
    samples = parse_samples(chall)

    print("[+] r =", r)
    print("[+] samples =", len(samples))

    # Đừng bỏ connection bằng threshold 200000.
    # Ở nhiều version, r có thể lớn hơn nhiều; bỏ ở đây sẽ khiến script loop mãi.
    if r > (1 << 24):
        print("[!] r khá lớn; lattice có thể khó hơn, nhưng vẫn thử để debug")

    A_rows, b_vals = build_lwe_from_challenge(q, otp, samples, r)

    s_aux = qary_bdd_recover(
        A_rows=A_rows,
        b_vals=b_vals,
        q=q,
        r=r,
        n=N,
        m_select=72,
        tries=5,
    )

    if s_aux is None:
        print("[!] chưa recover được S_aux ở connection này")
        return False

    print("[+] recovered S_aux:")
    print(s_aux)

    with open("recovered_s_aux.txt", "w") as f:
        f.write("q = " + str(q) + "\n")
        f.write("q0 = " + str(q0) + "\n")
        f.write("r = " + str(r) + "\n")
        f.write("enc = " + enc + "\n")
        f.write("otp = " + repr(otp) + "\n")
        f.write("s_aux = " + repr(s_aux) + "\n")

    print("[+] saved recovered_s_aux.txt")
    return True

def main():
    if len(sys.argv) != 3:
        print(f"Usage: sage {sys.argv[0]} HOST PORT")
        sys.exit(1)

    host = sys.argv[1]
    port = int(sys.argv[2])

    for i in range(100):
        print(f"========== attempt {i+1} ==========")
        if one_try(host, port):
            return

    print("[!] failed")

if __name__ == "__main__":
    import itertools
    main()