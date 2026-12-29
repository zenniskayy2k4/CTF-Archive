#!/usr/bin/env python3
from pwn import *
from collections import defaultdict
from z3 import *

HOST = "chal.whale-tw.com"
PORT = 51337

G = 2

# Stage 1 params
M512 = 1 << 512
E1 = 1 << 1022
D1 = 1 << 508

# Stage 2 params
E2 = 1 << 1022
STAGE2_ROUNDS = 300
STAGE2_USE = 32
Z3_TIMEOUT_MS = 300_000


def recv_int_after(io, marker: bytes) -> int:
    io.recvuntil(marker)
    return int(io.recvline().strip())


def oracle(io, e: int, accept=False, w=None):
    io.recvuntil(b"a=")
    a = int(io.recvline().strip())

    io.sendlineafter(b"e=", str(e).encode())

    io.recvuntil(b"z=")
    z = int(io.recvline().strip())

    io.sendlineafter(b"verifier accept? (Y/N)", b"Y" if accept else b"N")

    if accept:
        io.sendlineafter(b"w=", str(w).encode())

    return a, z


def ceil_div(a, b):
    return -((-a) // b)

def recover_stage1(io):
    p = recv_int_after(io, b"p=")
    A = recv_int_after(io, b"A=")
    C = recv_int_after(io, b"C=")

    log.info(f"stage1 p = {p}")
    log.info(f"stage1 A = {A}")
    log.info(f"stage1 C = {C}")

    lo, hi = 0, M512 - 1
    good = 0
    pairs = []

    # Không cần nhiều quá. 150 good pairs là dư để score.
    TARGET_GOOD = 150

    while good < TARGET_GOOD:
        _, z0 = oracle(io, E1, accept=False)
        _, z1 = oracle(io, E1 + D1, accept=False)

        diff = z1 - z0

        # good pair: không bị wrap bởi pp trong hiệu
        if not (0 <= diff < (1 << 1022)):
            continue

        good += 1
        pairs.append(diff)

        cur_lo = ceil_div(diff - (M512 - 1), D1)
        cur_hi = (diff + (M512 - 1)) // D1

        lo = max(lo, cur_lo, 0)
        hi = min(hi, cur_hi, M512 - 1)

        log.info(f"stage1 interval after {good} good pairs: size={hi-lo+1}")

        if lo > hi:
            raise RuntimeError("stage1 interval broke; reconnect and retry")

        # nếu còn ít candidate thì vẫn collect thêm vài pair để score chắc hơn
        if hi - lo + 1 <= 8 and good >= 80:
            break

    log.info(f"stage1 final interval size = {hi-lo+1}")

    # Score candidate theo likelihood của noise = r1-r0.
    # r1-r0 là hiệu hai số uniform [0, 2^512), nên càng gần 0 càng likely.
    best_w = None
    best_score = None

    for cand in range(lo, hi + 1):
        score = 0

        ok = True
        for diff in pairs:
            noise = diff - D1 * cand

            if not (-(M512 - 1) <= noise <= M512 - 1):
                ok = False
                break

            # triangular distribution: P(noise=d) proportional M512 - abs(d)
            weight = M512 - abs(noise)
            if weight <= 0:
                ok = False
                break

            # tránh floating point lớn: score bằng tổng bit_length gần đúng
            score += weight.bit_length()

        if ok and (best_score is None or score > best_score):
            best_score = score
            best_w = cand

    if best_w is None:
        raise RuntimeError("no stage1 candidate survived")

    log.success(f"stage1 chosen w = {best_w}")
    log.info(f"stage1 candidates were [{lo}, {hi}]")

    oracle(io, E1, accept=True, w=best_w)
    return best_w

def bv32(x):
    return BitVecVal(x, 32)


def temper(y):
    y = y ^ LShR(y, 11)
    y = y ^ ((y << 7) & bv32(0x9D2C5680))
    y = y ^ ((y << 15) & bv32(0xEFC60000))
    y = y ^ LShR(y, 18)
    return y


def mt_next_expr(x0, x1, x397):
    y = (x0 & bv32(0x80000000)) | (x1 & bv32(0x7FFFFFFF))
    mag = If((y & bv32(1)) == bv32(1), bv32(0x9908B0DF), bv32(0))
    return x397 ^ LShR(y, 1) ^ mag


def add_block_add_const_constraint(s, out_words, ref_words, diff):
    """
    out_words == ref_words + diff mod 2^1024
    words are low -> high 32-bit words.
    Split 1024-bit add into 32 small 33-bit additions.
    """
    carry = BitVecVal(0, 1)

    for j in range(32):
        dword = (diff >> (32 * j)) & 0xffffffff

        total = (
            ZeroExt(1, ref_words[j])
            + BitVecVal(dword, 33)
            + ZeroExt(32, carry)
        )

        s.add(out_words[j] == Extract(31, 0, total))
        carry = Extract(32, 32, total)


def solve_mt_from_same_cluster(cluster):
    """
    cluster: list of (round_index, z), all same quotient group.

    block 0 = secret w
    round i uses block i+1
    """

    cluster = sorted(cluster, key=lambda x: x[0])

    MAX_BLOCK = 48
    selected = [(i, z) for i, z in cluster if i + 1 <= MAX_BLOCK]

    if len(selected) < 24:
        selected = cluster[:28]

    log.info(
        f"stage2 selected {len(selected)} samples, "
        f"max_round={max(i for i, _ in selected)}, "
        f"max_block={max(i + 1 for i, _ in selected)}"
    )

    ref_i, ref_z = selected[0]
    ref_block = ref_i + 1
    max_block = max(i + 1 for i, _ in selected)

    nwords = (max_block + 1) * 32
    log.info(f"MT reduced constraints: max_block={max_block}, nwords={nwords}")

    U = [BitVec(f"u_{i}", 32) for i in range(nwords)]

    s = SolverFor("QF_BV")
    s.set(timeout=Z3_TIMEOUT_MS)

    # MT19937 recurrence
    for k in range(nwords - 624):
        s.add(U[k + 624] == mt_next_expr(U[k], U[k + 1], U[k + 397]))

    words_cache = {}

    def block_words(block_idx):
        """
        Return 32 tempered output words, low -> high.
        CPython getrandbits(1024): first MT word is least significant.
        """
        if block_idx in words_cache:
            return words_cache[block_idx]

        base = block_idx * 32
        ws = [temper(U[base + j]) for j in range(32)]
        words_cache[block_idx] = ws
        return ws

    ref_words = block_words(ref_block)
    MOD1024 = 1 << 1024

    for i, z in selected[1:]:
        b = i + 1
        diff = (z - ref_z) % MOD1024
        add_block_add_const_constraint(s, block_words(b), ref_words, diff)

    log.info("Solving reduced MT19937 system with Z3...")
    chk = s.check()
    log.info(f"Z3 result = {chk}")

    if chk != sat:
        raise RuntimeError(
            "Z3 failed/timeout. Try MAX_BLOCK=36 or 48, and STAGE2_ROUNDS=350."
        )

    model = s.model()

    w_words = block_words(0)
    w = 0
    for j in range(32):
        w |= model.eval(w_words[j], model_completion=True).as_long() << (32 * j)

    log.success(f"stage2 w = {w}")
    return w


def recover_stage2(io):
    p = recv_int_after(io, b"p=")
    log.info(f"stage2 p = {p}")

    groups = defaultdict(list)

    for i in range(STAGE2_ROUNDS):
        a, z = oracle(io, E2, accept=False)

        # key = a / 2^z mod p = 2^(r-z)
        # For fixed e, same hidden quotient q gives same key.
        key = (a * pow(pow(G, z, p), -1, p)) % p
        groups[key].append((i, z))

        if (i + 1) % 25 == 0:
            sizes = sorted((len(v) for v in groups.values()), reverse=True)
            log.info(f"stage2 collected {i+1}, cluster sizes top={sizes[:5]}")

    best = max(groups.values(), key=len)
    log.info(f"best stage2 cluster size = {len(best)}")

    if len(best) < 30:
        raise RuntimeError("cluster too small; increase STAGE2_ROUNDS")

    w2 = solve_mt_from_same_cluster(best)

    # Accept any next round; only final w equality matters.
    oracle(io, E2, accept=True, w=w2)
    return w2


def main():
    io = remote(HOST, PORT)

    recover_stage1(io)
    recover_stage2(io)

    print(io.recvall(timeout=5).decode(errors="ignore"))


if __name__ == "__main__":
    main()