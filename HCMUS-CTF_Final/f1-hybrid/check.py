#!/usr/bin/env python3
import argparse
import re
import socket
import subprocess
import sys
from functools import reduce

try:
    import z3
except ImportError:
    print("[-] missing dependency: pip install z3-solver", file=sys.stderr)
    raise


MASK32 = (1 << 32) - 1
MASK48 = (1 << 48) - 1
SIZE = 23738715 // 2
CRC_POLY = 0xEDB88320

SBOX = [
    [0xC, 0x4, 0x6, 0x2, 0xA, 0x5, 0xB, 0x9, 0xE, 0x8, 0xD, 0x7, 0x0, 0x3, 0xF, 0x1],
    [0x6, 0x8, 0x2, 0x3, 0x9, 0xA, 0x5, 0xC, 0x1, 0xE, 0x4, 0x7, 0xB, 0xD, 0x0, 0xF],
    [0xB, 0x3, 0x5, 0x8, 0x2, 0xF, 0xA, 0xD, 0xE, 0x1, 0x7, 0x4, 0xC, 0x9, 0x6, 0x0],
    [0xC, 0x8, 0x2, 0x1, 0xD, 0x4, 0xF, 0x6, 0x7, 0x0, 0xA, 0x5, 0x3, 0xE, 0x9, 0xB],
    [0x7, 0xF, 0x5, 0xA, 0x8, 0x1, 0x6, 0xD, 0x0, 0x9, 0x3, 0xE, 0xB, 0x4, 0x2, 0xC],
    [0x5, 0xD, 0xF, 0x6, 0x9, 0x2, 0xC, 0xA, 0xB, 0x7, 0x8, 0x1, 0x4, 0x3, 0xE, 0x0],
    [0x8, 0xE, 0x2, 0x5, 0x6, 0x9, 0x1, 0xC, 0xF, 0x4, 0xB, 0x0, 0xD, 0xA, 0x3, 0x7],
    [0x1, 0x7, 0xE, 0xD, 0x0, 0x5, 0x8, 0x3, 0x4, 0xF, 0xA, 0x6, 0x9, 0xC, 0xB, 0x2],
]


def xor_rows(rows, selector):
    out = 0
    while selector:
        bit = selector & -selector
        out ^= rows[bit.bit_length() - 1]
        selector ^= bit
    return out


def compose(a, b):
    """Matrix for a(b(x)); matrices are row bitsets over GF(2)."""
    return [xor_rows(b, row) for row in a]


def apply_matrix(mat, vec):
    return [xor_rows(vec, row) for row in mat]


def identity_matrix(n):
    return [1 << i for i in range(n)]


def step_matrix(feedback):
    dim = 81
    rows = [0] * dim

    rows[0] = feedback & MASK48
    for i in range(1, 48):
        rows[i] = 1 << (i - 1)

    out_bit = 1 << 47
    crc_lsb = 1 << 48
    for k in range(32):
        row = 0
        if k < 31:
            row ^= 1 << (48 + k + 1)
        if (CRC_POLY >> k) & 1:
            row ^= crc_lsb ^ out_bit
        rows[48 + k] = row

    rows[80] = 1 << 80
    return rows


def jump_matrix(mat, n):
    result = identity_matrix(81)
    power = mat
    while n:
        if n & 1:
            result = compose(power, result)
        power = compose(power, power)
        n >>= 1
    return result


def feedback_from_seed(seed, feedback_index):
    value = 0
    for bit in range(47):
        source_bit = feedback_index + bit
        byte_idx = len(seed) - 1 - (source_bit // 8)
        bit_idx = source_bit % 8
        value |= ((seed[byte_idx] >> bit_idx) & 1) << bit
    return (1 << 47) | value


def choose_feedback_index(seed):
    # Sparse feedback makes the generated Z3 formula a little friendlier.
    return min(range(2048 - 47 + 1), key=lambda i: feedback_from_seed(seed, i).bit_count())


def affine_round_key_masks(feedback):
    const = 1 << 48
    step = step_matrix(feedback)
    jump_rk = jump_matrix(step, SIZE)

    state = [0] * 81
    for i in range(48):
        state[i] = 1 << i
    for i in range(48, 80):
        state[i] = const
    state[80] = const

    keys = []
    for round_i in range(32):
        for i in range(48, 80):
            state[i] = const
        state = apply_matrix(jump_rk, state)
        keys.append([state[48 + bit] ^ const for bit in range(32)])
        if round_i % 2 == 0:
            state = apply_matrix(step, state)
    return keys


def affine_eval(mask, key):
    return ((mask >> 48) & 1) ^ ((mask & MASK48 & key).bit_count() & 1)


def materialize_round_keys(round_key_masks, key):
    out = []
    for masks in round_key_masks:
        value = 0
        for bit, mask in enumerate(masks):
            value |= affine_eval(mask, key) << bit
        out.append(value)
    return out


def sub_u32(x):
    out = 0
    for nib in range(8):
        out |= SBOX[nib][(x >> (4 * nib)) & 0xF] << (4 * nib)
    return out


def rol32(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK32


def decrypt_block(ct, round_keys):
    hi = int.from_bytes(ct[:4], "big")
    lo = int.from_bytes(ct[4:], "big")
    for r in range(31, -1, -1):
        t = rol32(sub_u32((lo + round_keys[r]) & MASK32), 11) ^ hi
        if r == 0:
            hi, lo = t, lo
        else:
            hi, lo = lo, t
    return hi.to_bytes(4, "big") + lo.to_bytes(4, "big")


def encrypt_block(pt, round_keys):
    hi = int.from_bytes(pt[:4], "big")
    lo = int.from_bytes(pt[4:], "big")
    for r in range(32):
        t = rol32(sub_u32((lo + round_keys[r]) & MASK32), 11) ^ hi
        if r == 31:
            hi, lo = t, lo
        else:
            hi, lo = lo, t
    return hi.to_bytes(4, "big") + lo.to_bytes(4, "big")


def z3_sbox_nibble(expr, table):
    out = z3.BitVecVal(table[15], 4)
    for i in range(14, -1, -1):
        out = z3.If(expr == i, z3.BitVecVal(table[i], 4), out)
    return out


def z3_sub_u32(x):
    pieces = []
    for nib in range(8):
        part = z3.Extract(4 * nib + 3, 4 * nib, x)
        pieces.append(z3_sbox_nibble(part, SBOX[nib]))
    return z3.Concat(*reversed(pieces))


def z3_parity_bit(key, mask):
    terms = [z3.Extract(i, i, key) == z3.BitVecVal(1, 1) for i in range(48) if (mask >> i) & 1]
    if (mask >> 48) & 1:
        terms.append(z3.BoolVal(True))
    if not terms:
        return z3.BoolVal(False)
    return reduce(lambda a, b: z3.Xor(a, b), terms)


def z3_round_key(key, masks):
    value = z3.BitVecVal(0, 32)
    for bit, mask in enumerate(masks):
        value = value | z3.If(z3_parity_bit(key, mask), z3.BitVecVal(1 << bit, 32), z3.BitVecVal(0, 32))
    return value


def z3_encrypt_block(pt, round_keys):
    hi = z3.BitVecVal(int.from_bytes(pt[:4], "big"), 32)
    lo = z3.BitVecVal(int.from_bytes(pt[4:], "big"), 32)
    for r, rk in enumerate(round_keys):
        t = z3.RotateLeft(z3_sub_u32(lo + rk), 11) ^ hi
        if r == 31:
            hi, lo = t, lo
        else:
            hi, lo = lo, t
    return z3.Concat(hi, lo)


def recover_key(round_key_masks, pairs):
    key = z3.BitVec("key", 48)
    round_keys = [z3_round_key(key, masks) for masks in round_key_masks]
    solver = z3.Solver()
    for pt, ct in pairs:
        solver.add(z3_encrypt_block(pt, round_keys) == z3.BitVecVal(int.from_bytes(ct, "big"), 64))

    print("[*] solving key with Z3...")
    if solver.check() != z3.sat:
        raise RuntimeError("Z3 could not find a key")
    return solver.model()[key].as_long()


class Tube:
    def __init__(self, host=None, port=None, argv=None):
        self.proc = None
        if host is not None:
            self.sock = socket.create_connection((host, port))
            self.r = self.sock.makefile("rb", buffering=0)
            self.w = self.sock.makefile("wb", buffering=0)
        else:
            self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.r = self.proc.stdout
            self.w = self.proc.stdin

    def recv_until(self, token):
        token = token.encode()
        data = bytearray()
        while token not in data:
            c = self.r.read(1)
            if not c:
                raise EOFError(data.decode(errors="replace"))
            data += c
        return bytes(data)

    def recv_line(self):
        data = self.r.readline()
        if not data:
            raise EOFError
        return data.decode(errors="replace").strip()

    def send_line(self, s):
        if isinstance(s, str):
            s = s.encode()
        self.w.write(s + b"\n")
        self.w.flush()


def parse_seed(banner):
    match = re.search(rb"=\s*([0-9a-fA-F]{512})", banner)
    if not match:
        raise ValueError(f"could not parse seed banner: {banner!r}")
    return bytes.fromhex(match.group(1).decode())


def oracle_encrypt(io, pt):
    io.recv_until(">> ")
    io.send_line("1")
    io.recv_until(">> ")
    io.send_line(pt.hex())
    return bytes.fromhex(io.recv_line())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host", nargs="?")
    ap.add_argument("port", nargs="?", type=int)
    ap.add_argument("--local", nargs=argparse.REMAINDER, help="run a local command, for example: --local ./target/release/chall")
    ap.add_argument("--pairs", type=int, default=2)
    args = ap.parse_args()
    if args.pairs < 1 or args.pairs > len([
        "0000000000000000",
        "0011223344556677",
        "fedcba9876543210",
        "1122334455667788",
        "0123456789abcdef",
    ]):
        ap.error("--pairs must be between 1 and 5")

    if args.local:
        io = Tube(argv=args.local)
    elif args.host and args.port:
        io = Tube(host=args.host, port=args.port)
    else:
        ap.error("use HOST PORT for remote, or --local COMMAND")

    banner = io.recv_until(">> ")
    seed = parse_seed(banner)
    feedback_index = choose_feedback_index(seed)
    feedback = feedback_from_seed(seed, feedback_index)
    print(f"[*] feedback_index = {feedback_index}, weight = {feedback.bit_count()}")
    io.send_line(str(feedback_index))

    print("[*] building affine key schedule...")
    round_key_masks = affine_round_key_masks(feedback)

    pts = [
        bytes.fromhex("0000000000000000"),
        bytes.fromhex("0011223344556677"),
        bytes.fromhex("fedcba9876543210"),
        bytes.fromhex("1122334455667788"),
        bytes.fromhex("0123456789abcdef"),
    ]
    pairs = []
    for pt in pts[: args.pairs]:
        ct = oracle_encrypt(io, pt)
        print(f"[*] oracle: {pt.hex()} -> {ct.hex()}")
        pairs.append((pt, ct))

    key = recover_key(round_key_masks, pairs[:1])
    round_keys = materialize_round_keys(round_key_masks, key)
    if any(encrypt_block(pt, round_keys) != ct for pt, ct in pairs):
        print("[*] first model failed verification, adding all oracle pairs...")
        key = recover_key(round_key_masks, pairs)
        round_keys = materialize_round_keys(round_key_masks, key)
    print(f"[*] recovered equivalent key state = {key:012x}")

    io.recv_until(">> ")
    io.send_line("3")
    challenge_ct = bytes.fromhex(io.recv_line())
    guess = decrypt_block(challenge_ct, round_keys)
    print(f"[*] challenge ct = {challenge_ct.hex()}")
    print(f"[*] guess        = {guess.hex()}")
    io.recv_until(">> ")
    io.send_line(guess.hex())

    try:
        while True:
            line = io.recv_line()
            print(line)
    except EOFError:
        pass


if __name__ == "__main__":
    main()
