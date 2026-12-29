#!/usr/bin/env python3
import argparse
import random
import re
import socket
import subprocess
import sys

from z3 import (
    And,
    BitVec,
    BitVecVal,
    Concat,
    Extract,
    If,
    Or,
    Then,
    ULT,
    sat,
)


BLOCK_BYTES = 8
NIBBLES = 16
DEFAULT_ROUNDS = 12

PERM = [
    5, 44, 34, 62, 13, 29, 9, 59, 47, 23, 43, 39, 18, 35, 51, 21,
    2, 48, 45, 7, 54, 46, 30, 10, 3, 12, 42, 1, 11, 37, 19, 0,
    55, 60, 32, 38, 27, 49, 20, 58, 15, 36, 53, 56, 31, 52, 6, 40,
    14, 28, 26, 24, 63, 61, 16, 33, 41, 4, 17, 25, 22, 8, 50, 57,
]


class Tube:
    def __init__(self, sock=None, proc=None):
        self.sock = sock
        self.proc = proc
        self.buf = b""

    @classmethod
    def remote(cls, host, port):
        return cls(sock=socket.create_connection((host, port)))

    @classmethod
    def local(cls, argv):
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        return cls(proc=proc)

    def sendline(self, data=b""):
        if isinstance(data, str):
            data = data.encode()
        data += b"\n"
        if self.sock:
            self.sock.sendall(data)
        else:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()

    def _recv(self, n=4096):
        if self.sock:
            return self.sock.recv(n)
        return self.proc.stdout.read(1)

    def read_until(self, marker):
        if isinstance(marker, str):
            marker = marker.encode()
        while marker not in self.buf:
            chunk = self._recv()
            if not chunk:
                raise EOFError("connection closed")
            self.buf += chunk
        idx = self.buf.index(marker) + len(marker)
        out, self.buf = self.buf[:idx], self.buf[idx:]
        return out

    def readline(self):
        return self.read_until(b"\n")


def int_to_nibbles(x):
    return [(x >> (4 * i)) & 0xF for i in range(NIBBLES)]


def bytes_to_block(b):
    return int.from_bytes(b, "little")


def block_to_bytes(x):
    return x.to_bytes(BLOCK_BYTES, "little")


def bv_perm(nibbles):
    bits = [None] * 64
    for pos in range(64):
        bits[PERM[pos]] = Extract(pos % 4, pos % 4, nibbles[pos // 4])

    out = []
    for i in range(NIBBLES):
        b = bits[4 * i:4 * i + 4]
        out.append(Concat(b[3], b[2], b[1], b[0]))
    return out


def bv_swap_value(x, a, b):
    return If(x == a, b, If(x == b, a, x))


def bv_window_sbox(box, x, swaps):
    for swap_id in range(2 * box + 7, 2 * box - 1, -1):
        a, b = swaps[swap_id]
        x = bv_swap_value(x, a, b)
    return x


def bv_window_encrypt_block(pt, rounds, swaps):
    state = [BitVecVal(v, 4) for v in int_to_nibbles(pt)]
    for _ in range(rounds - 1):
        state = [bv_window_sbox(i % 4, state[i], swaps) for i in range(NIBBLES)]
        state = bv_perm(state)
    return [bv_window_sbox(i % 4, state[i], swaps) for i in range(NIBBLES)]


def recover_sboxes(pairs, rounds):
    solver = Then("simplify", "propagate-values", "solve-eqs", "bit-blast", "sat").solver()
    swaps = [(BitVec(f"a_{i}", 4), BitVec(f"b_{i}", 4)) for i in range(14)]
    for a, b in swaps:
        solver.add(Or(And(a == BitVecVal(0, 4), b == BitVecVal(0, 4)), ULT(a, b)))

    for pt, ct in pairs:
        enc = bv_window_encrypt_block(pt, rounds, swaps)
        for got, want in zip(enc, int_to_nibbles(ct)):
            solver.add(got == BitVecVal(want, 4))

    if solver.check() != sat:
        raise RuntimeError("Z3 could not recover a consistent S-box model")

    model = solver.model()
    return [
        [
            model.eval(bv_window_sbox(box, BitVecVal(x, 4), swaps)).as_long()
            for x in range(16)
        ]
        for box in range(4)
    ]


def py_sbox_layer(state, sboxes):
    out = 0
    for i in range(NIBBLES):
        out |= sboxes[i % 4][(state >> (4 * i)) & 0xF] << (4 * i)
    return out


def py_perm(state):
    out = 0
    for i, dst in enumerate(PERM):
        out |= ((state >> i) & 1) << dst
    return out


def py_encrypt_block(pt, rounds, sboxes):
    state = pt
    for _ in range(rounds - 1):
        state = py_perm(py_sbox_layer(state, sboxes))
    return py_sbox_layer(state, sboxes)


def parse_rounds(banner):
    m = re.search(rb"Working with (\d+) rounds\.", banner)
    return int(m.group(1)) if m else DEFAULT_ROUNDS


def query_encrypt(tube, pt):
    tube.sendline("E" + block_to_bytes(pt).hex())
    line = tube.readline().strip()
    tube.read_until(b"> ")
    return bytes_to_block(bytes.fromhex(line.decode()))


def solve_oracle(tube, rounds):
    random.seed(0xC0FFEE)
    pts = [0, (1 << 64) - 1]
    pts += [1 << i for i in range(64)]
    pts += [random.getrandbits(64) for _ in range(24)]

    pairs = []
    used = set()
    for pt in pts:
        if pt in used:
            continue
        used.add(pt)
        pairs.append((pt, query_encrypt(tube, pt)))
        print(f"[*] collected {len(pairs)} pairs", file=sys.stderr)
        if len(pairs) < 6:
            continue

        sboxes = recover_sboxes(pairs, rounds)
        ok = True
        for _ in range(4):
            probe = random.getrandbits(64)
            real = query_encrypt(tube, probe)
            pairs.append((probe, real))
            if py_encrypt_block(probe, rounds, sboxes) != real:
                ok = False
        if ok:
            return sboxes

    raise RuntimeError("ran out of oracle queries before finding a verified model")


def answer_challenges(tube, rounds, sboxes):
    tube.sendline()
    data = tube.read_until(b"Response: ")

    for _ in range(100):
        m = re.search(rb"Challenge: ([0-9a-fA-F]{16})", data)
        if not m:
            raise RuntimeError("could not parse challenge")

        challenge = bytes_to_block(bytes.fromhex(m.group(1).decode()))
        response = py_encrypt_block(challenge, rounds, sboxes)
        tube.sendline(block_to_bytes(response).hex())

        data = tube.read_until(b"Response: " if _ != 99 else b"\n")

    sys.stdout.buffer.write(data)
    rest = b""
    try:
        while True:
            chunk = tube._recv()
            if not chunk:
                break
            rest += chunk
    except Exception:
        pass
    sys.stdout.buffer.write(rest)


def main():
    parser = argparse.ArgumentParser(description="Solve rust-in-peace")
    parser.add_argument("host", nargs="?")
    parser.add_argument("port", nargs="?", type=int)
    parser.add_argument("--local", nargs="+", help="run a local challenge command")
    args = parser.parse_args()

    if args.local:
        tube = Tube.local(args.local)
    elif args.host and args.port:
        tube = Tube.remote(args.host, args.port)
    else:
        parser.error("use --local ./chall or provide host port")

    banner = tube.read_until(b"> ")
    rounds = parse_rounds(banner)
    print(f"[*] rounds = {rounds}", file=sys.stderr)

    sboxes = solve_oracle(tube, rounds)
    print(f"[*] recovered sboxes = {sboxes}", file=sys.stderr)

    answer_challenges(tube, rounds, sboxes)


if __name__ == "__main__":
    main()
