# solve_with_P.py
from math import gcd
from itertools import combinations
from sympy import Poly, symbols, resultant, isprime
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from fpylll import IntegerMatrix, LLL

x = symbols("x")

orbit = [
    46157012221654917396851254347154820393060391878580715960476654689260395468184,
    36926194633341127588542680684095293820802193681748458943524916140809713523560,
    16005201943847263206512436577001283414470030273089746675203830598137794555134,
    28937919714389596084610407023450127584695575606301484773390370819366639643218,
    11459012353705334109041842799942754581703065868230253271729711591416155557180,
    31030059279554219046464541926833857543445131889728181065565033726460506326840,
    20987315604501021667042879662101693092441980938033961081037347214532349371248,
    76741461130245451493723909055453557280102065396647043801270629949855565452326,
    84258885183671683674472390974667571532577240974449641001706593550302243268268,
    59535034089467707172052245359810812420431903279354584714432674122159502991956,
    7115679899033391144975170596669540596311296590450661546000723388170577963715,
    35572951991838484594163260879328705523576344587262461128887804475450813563036,
    85569022704397114858282741078883377190544624744955636482627379979792474136036,
    5047270986830280372910174287287823507537624765267582560460157826800286170460,
]

star = bytes.fromhex(
    "1664ff83cbca2643b357bcdc8c3d6e1548615a18cec73e734a82e163b32a9b0c367c61bab01140a04ac8eda8b007d1d6"
)

# Fill this once recovered / if provided by author.
P = None
assert P is not None and P > max(orbit)


def find_ortho_mod(mod, vecs):
    """
    Return short integer vectors lambda such that lambda dot vec == 0 mod mod
    for every vec in vecs.
    """
    r = len(vecs)
    n = len(vecs[0])

    M = IntegerMatrix(n + r, r + n)

    # [ vecs^T | I ]
    # [ mod*I  | 0 ]
    #
    # Scale first r columns by mod, same trick as common Stern/ECLCG solvers.
    for i in range(n):
        for j in range(r):
            M[i, j] = int(vecs[j][i]) * mod
        M[i, r + i] = 1

    for j in range(r):
        M[n + j, j] = mod * mod

    LLL.reduction(M)

    rows = []
    for i in range(n + r):
        if all(M[i, j] == 0 for j in range(r)):
            rows.append([int(M[i, r + k]) for k in range(n)])
    return rows


def recover_p_and_a(P):
    """
    Use moon differences:
        d_i = y_i - y_{i+1}
        d_{i+1} = a*d_i mod p

    For i >= 2:
        y_i ≡ x_i - A*x_{i-1} mod P
    so:
        d_i ≡ (x_i - x_{i+1}) + A*(x_i - x_{i-1}) mod P

    Build modular orthogonal relations independent of A.
    """
    U, V = [], []
    for idx in range(1, len(orbit) - 1):
        U.append((orbit[idx] - orbit[idx + 1]) % P)
        V.append((orbit[idx] - orbit[idx - 1]) % P)

    # 12 moon-difference residues available.
    # n=11,t=2 works reliably when P is known.
    n = 11
    t = len(U) - n + 1
    assert t == 2

    vecs = []
    for s in range(t):
        vecs.append(U[s : s + n])
        vecs.append(V[s : s + n])

    rows = find_ortho_mod(P, vecs)

    polys = []
    for row in rows[:8]:
        f = Poly(sum(row[i] * x**i for i in range(n)), x, domain="ZZ")
        polys.append(f)

    g = 0
    for f, h in combinations(polys, 2):
        R = abs(int(resultant(f, h, x)))
        if R:
            g = gcd(g, R)

    # g is usually p or a small multiple of p.
    cand = g
    while cand % 2 == 0:
        cand //= 2

    assert cand.bit_length() == 311
    assert isprime(cand)

    p = cand

    # Recover a as common root of the polynomials modulo p.
    roots = None
    for f in polys[:4]:
        rs = set(int(r) for r in f.set_domain(f"GF({p})").all_roots())
        roots = rs if roots is None else roots & rs

    assert roots
    a = roots.pop()
    return p, a


def try_decrypt(X):
    key = int(X).to_bytes(32, "big")
    pt = AES.new(key, AES.MODE_ECB).decrypt(star)
    try:
        return unpad(pt, 16)
    except ValueError:
        return None