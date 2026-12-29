#!/usr/bin/env python3
import argparse
import hashlib
import random
import re
import socket
import time


def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def randbytes_compat(r: random.Random, n: int) -> bytes:
    # CPython random.Random.randbytes(n) == getrandbits(n*8).to_bytes(n, "little")
    if hasattr(r, "randbytes"):
        return r.randbytes(n)
    return r.getrandbits(n * 8).to_bytes(n, "little")


def make_seed_from_timestamp(ts: int) -> str:
    r = random.Random(ts)
    return randbytes_compat(r, 16).hex()


def roll(seed: str, round_idx: int) -> int:
    return int(sha(f"{seed}-{round_idx}"), 16) % 100


def recover_seed(commitment: str, window: int):
    now = int(time.time())

    # Search near current time first: 0, -1, +1, -2, +2, ...
    for delta in range(window + 1):
        for ts in (now - delta, now + delta):
            seed = make_seed_from_timestamp(ts)
            if sha(seed) == commitment:
                return seed, ts

    return None, None


class Tube:
    def __init__(self, host: str, port: int):
        self.sock = socket.create_connection((host, port), timeout=10)
        self.sock.settimeout(10)
        self.buf = b""

    def recv_until(self, token: bytes, timeout: float = 10.0) -> bytes:
        self.sock.settimeout(timeout)

        while token not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                break
            self.buf += chunk

        if token in self.buf:
            idx = self.buf.index(token) + len(token)
            out = self.buf[:idx]
            self.buf = self.buf[idx:]
            return out

        out = self.buf
        self.buf = b""
        return out

    def sendline(self, data: bytes):
        self.sock.sendall(data + b"\n")

    def recvall(self, timeout: float = 2.0) -> bytes:
        self.sock.settimeout(timeout)
        out = self.buf
        self.buf = b""

        while True:
            try:
                chunk = self.sock.recv(4096)
                if not chunk:
                    break
                out += chunk
            except socket.timeout:
                break

        return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("host")
    parser.add_argument("port", type=int)
    parser.add_argument(
        "--window",
        type=int,
        default=86400,
        help="seconds around current time to brute force, default: 86400",
    )
    args = parser.parse_args()

    io = Tube(args.host, args.port)

    banner = io.recv_until(b"to win!\n")
    print(banner.decode(errors="replace"), end="")

    m = re.search(rb"commitment:([0-9a-f]{64})", banner)
    if not m:
        print("[!] Could not parse commitment")
        print(io.recvall().decode(errors="replace"))
        return

    commitment = m.group(1).decode()
    print(f"[*] commitment = {commitment}")

    seed, ts = recover_seed(commitment, args.window)
    if seed is None:
        print("[!] Seed not found.")
        print("[!] Try a bigger window, for example:")
        print(f"    python3 {__file__} {args.host} {args.port} --window 604800")
        return

    print(f"[+] recovered timestamp = {ts}")
    print(f"[+] recovered seed      = {seed}")

    for i in range(5):
        prompt = io.recv_until(b"enter your guess: ")
        print(prompt.decode(errors="replace"), end="")

        g = roll(seed, i)
        print(g)
        io.sendline(str(g).encode())

    rest = io.recvall()
    print(rest.decode(errors="replace"), end="")


if __name__ == "__main__":
    main()