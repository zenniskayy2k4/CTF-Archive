from math import gcd
from .util import hash_int

def verify_relation_proof(h1, h2, a, s, N):
    if not (1 < h1 < N - 1 and 1 < h2 < N - 1):
        return False
    if gcd(h1, N) != 1 or gcd(h2, N) != 1:
        return False
    if not (1 <= a < N and s >= 0):
        return False
    c = hash_int("rune-proof-v1", h1, h2, a, N)
    lhs = pow(h2, s, N)
    rhs = (a * pow(h1, c, N)) % N
    return lhs == rhs
