from hashlib import sha256
from secrets import randbits

from .config import LCG_BITS, LCG_C, LCG_OBSERVED, LCG_WANTED

MASK64 = (1 << 64) - 1


def derive_lcg_multiplier(charm: bytes) -> int:
    h = sha256(b"lcg-multiplier-v2:" + charm).digest()
    val = int.from_bytes(h[:8], "big")
    return val | 1 


def step(state: int, a: int) -> int:
    return (state * a + LCG_C) & MASK64


def leak(state: int) -> int:
    return state >> (64 - LCG_BITS)


def make_lcg_trace(charm: bytes) -> tuple[list[int], list[int]]:
    a = derive_lcg_multiplier(charm)
    state = randbits(64)
    values = []
    for _ in range(LCG_OBSERVED + LCG_WANTED):
        state = step(state, a)
        values.append(leak(state))
    return values[:LCG_OBSERVED], values[LCG_OBSERVED:]
