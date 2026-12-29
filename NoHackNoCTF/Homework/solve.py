#!/usr/bin/env python3
import re
import sys
import argparse
import mpmath as mp
from pwn import *

context.log_level = "info"

NUM_RE = r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:e[-+]?\d+)?"

def recover_secret(text: str) -> str:
    mp.mp.dps = 900

    n = int(re.search(r"^n = (\d+)", text, re.M).group(1))
    T = mp.mpf(re.search(r"^a_plus_d = (" + NUM_RE + r")", text, re.M).group(1))
    D = mp.mpf(re.search(r"^bc = (" + NUM_RE + r")", text, re.M).group(1))

    c_blob = re.search(r"C = \[(.*)\]\s*$", text, re.S).group(1)
    pairs = re.findall(r"\((" + NUM_RE + r"),(" + NUM_RE + r")\)", c_blob)

    if len(pairs) != 32:
        raise RuntimeError(f"Expected 32 C pairs, got {len(pairs)}")

    # Interpret pair (u, v) as u + v * sqrt(D).
    # D is usually negative, so sqrt(D) is imaginary.
    for sign in (1, -1):
        sqrt_D = mp.sqrt(D)
        z_pow = mp.power(T + sign * sqrt_D, n)

        R = []
        Y = []

        for u_s, v_s in pairs:
            u = mp.mpf(u_s)
            v = mp.mpf(v_s)
            w = (u + v * sqrt_D) / z_pow

            R.append(mp.re(w))
            Y.append(mp.im(w) / mp.im(sqrt_D))

        # After division, each char satisfies:
        #   R[i] = L * secret[i] + K * Y[i]
        # L and K are run-wide constants caused by the hidden matrix basis.
        # Brute force the first two printable chars to solve L,K.
        best = None

        for c0 in range(33, 127):
            for c1 in range(33, 127):
                den = mp.mpf(c0) * Y[1] - mp.mpf(c1) * Y[0]
                if abs(den) < mp.mpf("1e-80"):
                    continue

                L = (R[0] * Y[1] - R[1] * Y[0]) / den
                if abs(L) < mp.mpf("1e-80"):
                    continue

                K = (R[0] - L * c0) / Y[0]

                chars = []
                max_err = mp.mpf("0")
                ok = True

                for r, y in zip(R, Y):
                    val = (r - K * y) / L
                    nearest = mp.nint(val)
                    err = abs(val - nearest)
                    ci = int(nearest)

                    if err > mp.mpf("1e-4") or not (33 <= ci <= 126):
                        ok = False
                        break

                    chars.append(ci)
                    max_err = max(max_err, err)

                if ok and (best is None or max_err < best[0]):
                    best = (max_err, "".join(chr(c) for c in chars))

        if best is not None:
            return best[1]

    raise RuntimeError("Failed to recover secret")

def solve(io):
    io.sendlineafter(b"X size:", b"1 1")
    io.sendlineafter(b"Y size:", b"1 1")

    io.recvuntil(b"use shift      = ")
    shift = int(io.recvline().strip())
    log.info(f"shift = {shift}")

    io.sendlineafter(b"X data:", b"1e80")
    io.sendlineafter(b"Y data:", b"1")
    io.sendlineafter(b"op:", f"blend {shift}".encode())

    before_c = io.recvuntil(b"C = [")
    c_tail = io.recvline()
    text = (before_c + c_tail).decode("latin1")

    secret = recover_secret(text)
    log.success(f"secret = {secret!r}")

    io.sendline(secret.encode())
    print(io.recvall(timeout=5).decode("latin1", errors="replace"))

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--ssl", action="store_true")
    parser.add_argument("--bin", default="./chall")
    args = parser.parse_args()

    if args.host and args.port:
        io = remote(args.host, args.port, ssl=args.ssl)
    else:
        io = process([args.bin])

    solve(io)

if __name__ == "__main__":
    main()