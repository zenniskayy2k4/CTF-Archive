#!/usr/bin/env sage -python
from sage.all import *
from pwn import *
import re
import itertools
import multiprocessing as mp
from hashlib import sha256

HOST = "crypto.v1t.site"
PORT = 13237

context.log_level = "info"

MAX_TRIES = 10
FACTOR_TIMEOUT = 120

SMALL_FACTOR_BITS = 44
MIN_SUBGROUP_BITS = 112
MAX_SUFFIX_BYTES = 5
MAX_Q_CANDIDATES_PER_SUFFIX = 16

ALPH = list(range(ord("a"), ord("z") + 1))


def ceil_div(a, b):
    return -((-a) // b)


def bytes_to_int(bs):
    return int.from_bytes(bs, "big")


def hex_input_same_residue(x, p):
    x = int(x % p)
    if x.bit_length() > 100:
        return format(x, "x")
    return format(x + int(p), "x")


def choose_supersingular_curve(p):
    p = ZZ(p)

    if int(p % 4) == 3:
        # y^2 = x^3 + x, order = p + 1
        return ZZ(1), ZZ(0), "y^2 = x^3 + x"

    if int(p % 3) == 2:
        # y^2 = x^3 + 1, order = p + 1
        return ZZ(0), ZZ(1), "y^2 = x^3 + 1"

    return None


def factor_worker(n, q):
    try:
        fac = list(factor(ZZ(n), proof=False))
        q.put([(int(a), int(b)) for a, b in fac])
    except Exception as e:
        q.put(("ERR", repr(e)))


def factor_with_timeout(n, timeout=FACTOR_TIMEOUT):
    q = mp.Queue()
    p = mp.Process(target=factor_worker, args=(int(n), q))
    p.start()
    p.join(timeout)

    if p.is_alive():
        p.terminate()
        p.join()
        return None

    if q.empty():
        return None

    res = q.get()

    if isinstance(res, tuple) and res[0] == "ERR":
        raise RuntimeError(res[1])

    return [(ZZ(a), ZZ(b)) for a, b in res]


def smooth_odd_part_from_factor(fac):
    M = ZZ(1)
    has_large = False
    bound = ZZ(1) << SMALL_FACTOR_BITS

    for q, e in fac:
        q = ZZ(q)
        e = int(e)

        if q > (ZZ(1) << 60):
            has_large = True

        if q != 2 and q <= bound:
            M *= q ** e

    return M, has_large


def parse_prime(data):
    m = re.search(rb"Prime p = ([0-9]+)", data)
    if not m:
        raise ValueError("Cannot parse p from:\n" + data[-1000:].decode("latin-1", errors="replace"))
    return ZZ(int(m.group(1)))


def parse_point(data, label):
    if isinstance(data, bytes):
        data = data.decode("latin-1", errors="replace")

    pat = label + r":\s*\('0x([0-9a-fA-F]+)',\s*'0x([0-9a-fA-F]+)'\)"
    m = re.search(pat, data)

    if not m:
        raise ValueError(f"Cannot parse {label}. Tail:\n{data[-1500:]}")

    return ZZ(int(m.group(1), 16)), ZZ(int(m.group(2), 16))


def dlog_prime_power(P, Q, ell, exp):
    ell = ZZ(ell)
    exp = int(exp)

    x = ZZ(0)
    B = (ell ** (exp - 1)) * P

    for j in range(exp):
        T = (ell ** (exp - 1 - j)) * (Q - x * P)
        digit = discrete_log(T, B, ord=ell, operation="+")
        x += ZZ(digit) * (ell ** j)

    return x % (ell ** exp)


def dlog_smooth(P, Q, order):
    order = ZZ(order)
    residues = []
    moduli = []

    fac = list(factor(order, proof=False))
    log.info(f"smooth subgroup factorization = {fac}")

    for ell, exp in fac:
        ell = ZZ(ell)
        exp = int(exp)
        pe = ell ** exp

        log.info(f"solving DLP modulo {ell}^{exp}, bits={int(pe).bit_length()}")

        c = order // pe
        Pi = c * P
        Qi = c * Q

        xi = dlog_prime_power(Pi, Qi, ell, exp)
        residues.append(xi)
        moduli.append(pe)

    return ZZ(crt(residues, moduli)) % order



def suffix_bytes_needed_for_mod(mod):
    """
    Estimate worst-case suffix bytes needed for d = res + q*mod.
    If this returns > MAX_SUFFIX_BYTES, skip instance before doing DLP/recovery.
    """
    mod = int(mod)
    lo = bytes_to_int(b"a" * 21)
    hi = bytes_to_int(b"z" * 21)
    width = (hi - lo) // mod + 3
    k = max(1, (width.bit_length() + 7) // 8)
    return k, width.bit_length()


def recover_key_by_suffix(res, mod, G, Q):
    """
    Memory-safe recovery.

    Dùng đúng 5 suffix bytes. Nếu q range rộng hơn 2^40 một chút,
    ta thử nhiều q candidates cho mỗi suffix, thay vì nhảy sang lattice.
    """
    res = int(res)
    mod = int(mod)

    lo = bytes_to_int(b"a" * 21)
    hi = bytes_to_int(b"z" * 21)

    qlo = ceil_div(lo - res, mod)
    qhi = (hi - res) // mod

    if qlo > qhi:
        raise ValueError("empty q range")

    width = qhi - qlo + 1
    qbits = width.bit_length()

    k = MAX_SUFFIX_BYTES
    mod256 = 1 << (8 * k)

    if gcd(mod, mod256) != 1:
        raise ValueError("mod is even, suffix trick unavailable")

    # Số q candidates trung bình cho mỗi suffix.
    avg_cands = ceil_div(width, mod256)

    log.info(f"q width bits = {qbits}, using suffix bytes = {k}, avg q candidates/suffix ~= {avg_cands}")

    if avg_cands > MAX_Q_CANDIDATES_PER_SUFFIX:
        raise ValueError(
            f"too many q candidates per suffix: {avg_cands}; "
            f"skip this instance to avoid long brute"
        )

    inv_mod = int(inverse_mod(ZZ(mod % mod256), ZZ(mod256)))

    total = 26 ** k
    cnt = 0

    for suffix in itertools.product(ALPH, repeat=k):
        suffix_val = 0
        for c in suffix:
            suffix_val = (suffix_val << 8) | c

        # res + q*mod == suffix_val mod 256^k
        q0 = ((suffix_val - res) * inv_mod) % mod256

        t = ceil_div(qlo - q0, mod256)
        q = q0 + t * mod256

        while q <= qhi:
            d = ZZ(res + q * mod)
            bs = int(d).to_bytes(21, "big")

            if all(97 <= b <= 122 for b in bs):
                if d * G == Q:
                    return d, bs

            q += mod256

        cnt += 1
        if cnt % 1_000_000 == 0:
            log.info(f"suffix brute {cnt}/{total}")

    raise ValueError("key not found by suffix")

def recover_key_by_lattice(res, mod, G, Q):
    from sage.modules.free_module_integer import IntegerLattice

    res = ZZ(res)
    mod = ZZ(mod)

    nbytes = 21
    base = ZZ(bytes_to_int(b"a" * nbytes))
    target0 = (res - base) % mod

    weights = [ZZ(256) ** (nbytes - 1 - i) % mod for i in range(nbytes)]
    C = max(ZZ(1), mod // ZZ(26 * nbytes * 8))

    B = Matrix(ZZ, nbytes + 1, nbytes + 1)
    B[0, 0] = mod

    for i in range(nbytes):
        B[i + 1, 0] = weights[i]
        B[i + 1, i + 1] = C

    L = IntegerLattice(B, lll_reduce=True)

    for center in [12, 13, 10, 15, 8, 17]:
        target = vector(ZZ, [target0] + [C * center for _ in range(nbytes)])
        cv = L.closest_vector(target)

        es = []
        ok = True

        for i in range(nbytes):
            if cv[i + 1] % C != 0:
                ok = False
                break

            e = int(cv[i + 1] // C)

            if not (0 <= e <= 25):
                ok = False
                break

            es.append(e)

        if not ok:
            continue

        bs = bytes([97 + e for e in es])
        d = ZZ(bytes_to_int(bs))

        if d % mod == res % mod and d * G == Q:
            return d, bs

    raise ValueError("lattice key recovery failed")


def recover_key(res, mod, G, Q):
    # Memory-safe mode: do NOT use lattice/CVP because Sage may get OOM-killed.
    return recover_key_by_suffix(res, mod, G, Q)


def verify_like_server(E, G, Q, r, s, msg):
    N = ZZ(E.order())
    p = ZZ(E.base_field().order())

    if not (0 < r < N and 0 < s < N):
        return False

    h = ZZ(int(sha256(msg).hexdigest(), 16))
    rhs = (h % N) * G + (r % N) * Q

    if rhs.is_zero():
        return False

    try:
        Rc = E.lift_x(Integer(r % p))
    except Exception:
        return False

    return s * Rc == rhs or s * (-Rc) == rhs


def forge_signature(E, G, Q, d, msg):
    N = ZZ(E.order())
    h = ZZ(int(sha256(msg).hexdigest(), 16))

    while True:
        k = ZZ.random_element(1, N)

        if gcd(k, N) != 1:
            continue

        P = k * G

        if P.is_zero():
            continue

        r = ZZ(P.xy()[0]) % N

        if r == 0:
            continue

        s = (inverse_mod(k, N) * (h + r * d)) % N

        if s == 0:
            continue

        if verify_like_server(E, G, Q, r, s, msg):
            return r, s


def one_try(idx):
    log.info(f"========== TRY {idx} ==========")

    io = remote(HOST, PORT, timeout=30)

    # Nhận menu đầu tiên.
    io.recvuntil(b"Your choice:", timeout=60)
    io.sendline(b"3")

    # Nhận luôn tới prompt nhập a, rồi parse p từ chunk này.
    data = io.recvuntil(b"Enter the coefficient a", timeout=120)
    p = parse_prime(data)

    log.info(f"p = {p}")
    log.info(f"p mod 12 = {int(p % 12)}")

    chosen = choose_supersingular_curve(p)

    if chosen is None:
        log.warning("p not suitable for simple supersingular curve, retry")
        io.close()
        return False

    a_res, b_res, desc = chosen
    N = p + 1

    log.info(f"chosen curve: {desc}")
    log.info("factoring p + 1 locally")

    fac = factor_with_timeout(N, FACTOR_TIMEOUT)

    if fac is None:
        log.warning("local factor timeout, retry")
        io.close()
        return False

    log.info(f"factor(p+1) = {fac}")

    M, has_large = smooth_odd_part_from_factor(fac)

    if not has_large:
        log.warning("server would reject: no factor > 2^60")
        io.close()
        return False

    log.info(f"selected odd smooth part bits = {int(M).bit_length()}")

    if int(M).bit_length() < MIN_SUBGROUP_BITS:
        log.warning(f"smooth part too small, need >= {MIN_SUBGROUP_BITS}")
        io.close()
        return False

    # recvuntil phía trên dừng ở substring "Enter the coefficient a",
    # vẫn còn phần " (hex): " trong buffer/prompt. Cứ sendline luôn được.
    io.sendline(hex_input_same_residue(a_res, p).encode())

    io.recvuntil(b"Enter the coefficient b", timeout=60)
    io.sendline(hex_input_same_residue(b_res, p).encode())

    log.info("waiting server to create/factor new curve")
    out = io.recvuntil(b"Your choice:", timeout=180)

    qx, qy = parse_point(out, "New Public key")
    gx, gy = parse_point(out, "New Base point G")

    K = GF(p)
    E = EllipticCurve(K, [K(a_res), K(b_res)])

    if ZZ(E.order()) != N:
        log.warning(f"unexpected order: {E.order()} != {N}")
        io.close()
        return False

    G = E(K(gx), K(gy))
    Q = E(K(qx), K(qy))

    H = (N // M) * G
    QH = (N // M) * Q

    if H.is_zero():
        log.warning("projected point is zero, retry")
        io.close()
        return False

    ordH = ZZ(H.order())

    log.info(f"ord(H) bits = {int(ordH).bit_length()}")
    log.info(f"ord(H) = {ordH}")

    if int(ordH).bit_length() < MIN_SUBGROUP_BITS:
        log.warning("random G missed too much smooth subgroup for suffix-only mode, retry")
        io.close()
        return False

    need_k, qbits = suffix_bytes_needed_for_mod(ordH)
    log.info(f"estimated q width bits = {qbits}, estimated suffix bytes = {need_k}")

    if need_k > MAX_SUFFIX_BYTES:
        log.warning("this instance would need lattice or 6-byte suffix brute; skip to avoid OOM")
        io.close()
        return False

    log.info("solving DLP")
    res = dlog_smooth(H, QH, ordH)

    log.success(f"d mod ord(H) = {hex(int(res))}")

    log.info("recovering private key")
    d, key_bytes = recover_key(res, ordH, G, Q)

    log.success(f"private key bytes = {key_bytes!r}")
    log.success(f"d = {hex(int(d))}")

    msg = b"give me the flag"

    log.info("forging signature")
    r, s = forge_signature(E, G, Q, d, msg)

    log.success(f"r = {hex(int(r))}")
    log.success(f"s = {hex(int(s))}")

    io.sendline(b"4")

    io.recvuntil(b"(hex):", timeout=60)
    io.sendline(msg.hex().encode())

    io.recvuntil(b"Enter r (hex):", timeout=60)
    io.sendline(format(int(r), "x").encode())

    io.recvuntil(b"Enter s (hex):", timeout=60)
    io.sendline(format(int(s), "x").encode())

    final = io.recvall(timeout=10)
    print(final.decode("latin-1", errors="replace"))

    io.close()

    return b"{" in final or b"flag" in final.lower()


def main():
    for i in range(1, MAX_TRIES + 1):
        try:
            if one_try(i):
                log.success("done")
                return
        except KeyboardInterrupt:
            raise
        except EOFError as e:
            log.warning(f"EOF: {e}")
        except Exception as e:
            log.warning(f"try {i} exception: {repr(e)}")

    log.failure("failed; try lowering MIN_SUBGROUP_BITS to 112 or increasing FACTOR_TIMEOUT")


if __name__ == "__main__":
    main()