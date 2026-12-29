#!/usr/bin/env python3
from pwn import *
import hashlib
import re
import time
import argparse
import multiprocessing as mp

HOST = "challs.scriptsorcerers.xyz"
PORT = 10276

PW = b"76667776"

POW_RE = re.compile(
    rb"sha256\(([A-Za-z0-9]+)\s*\+\s*\?\?\?\).*?\((\d+)\s+leading zero bits\)",
    re.S,
)

def solve_pow(prefix: bytes, bits: int) -> bytes:
    nonce = 0
    while True:
        suffix = str(nonce).encode()
        h = hashlib.sha256(prefix + suffix).digest()
        if int.from_bytes(h, "big") >> (256 - bits) == 0:
            return suffix
        nonce += 1

def one_attempt(worker_id=0, attempt_id=0, debug=False):
    io = None
    try:
        io = remote(HOST, PORT, timeout=10)

        prompt = io.recvuntil(b"???:", timeout=10)
        m = POW_RE.search(prompt)

        if not m:
            print(f"[W{worker_id}] cannot parse PoW prompt")
            print(prompt.decode(errors="ignore"))
            return None

        prefix = m.group(1)
        bits = int(m.group(2))

        suffix = solve_pow(prefix, bits)

        if debug:
            h = hashlib.sha256(prefix + suffix).hexdigest()
            print(f"[W{worker_id}] attempt={attempt_id}")
            print(f"[+] prefix = {prefix.decode()}")
            print(f"[+] suffix = {suffix.decode()}")
            print(f"[+] sha256 = {h}")

        # Server hỏi ??? nên chỉ gửi suffix/nonce
        io.sendline(suffix)

        # Đợi gateway PoW chuyển qua challenge
        banner = io.recvuntil(b"Continuing to the challenge...", timeout=10)

        if debug:
            print(banner.decode(errors="ignore"))

        # Quan trọng: đợi một chút rồi mới gửi password
        time.sleep(0.15)
        io.sendline(PW)

        out = io.recvall(timeout=5)

        text = out.decode(errors="ignore")

        if debug or b"wrong" not in out:
            print(f"[W{worker_id}] attempt {attempt_id}:")
            print(text)

        flag = re.search(rb"scriptCTF\{[^}]+\}", out)
        if flag:
            return flag.group(0)

        return None

    except EOFError:
        return None
    except Exception as e:
        if debug:
            print(f"[W{worker_id}] error: {repr(e)}")
        return None
    finally:
        try:
            if io is not None:
                io.close()
        except Exception:
            pass

def worker(worker_id, stop, debug):
    attempt_id = 0

    while not stop.is_set():
        attempt_id += 1

        flag = one_attempt(worker_id, attempt_id, debug)

        if flag:
            print("\n[+] FLAG FOUND:", flag.decode())
            stop.set()
            return

        if attempt_id % 10 == 0:
            print(f"[W{worker_id}] {attempt_id} attempts done")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    context.log_level = "error"

    if args.workers <= 1:
        stop = mp.Event()
        worker(0, stop, args.debug)
        return

    stop = mp.Event()
    procs = []

    for i in range(args.workers):
        p = mp.Process(target=worker, args=(i, stop, args.debug))
        p.start()
        procs.append(p)

    try:
        for p in procs:
            p.join()
    except KeyboardInterrupt:
        stop.set()
        for p in procs:
            p.terminate()

if __name__ == "__main__":
    mp.freeze_support()
    main()