import base64
import hashlib
import re
from pathlib import Path

import mpmath as mp
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

A = b"v1t::RSA_NoHashInHere_PoW_OTP::r1muru"

def H(x):
    return hashlib.sha256(x).digest()

def K(coffee, cream, sugar):
    x = ",".join(map(str, coffee)).encode()
    return hashlib.sha256(
        b"coffee"
        + H(x)
        + b"cream"
        + H(str(cream).encode())
        + b"sugar"
        + H(str(sugar).encode())
    ).digest()

def I(points, m):
    s = 0
    for i, (x, y) in enumerate(points):
        a = 1
        b = 1
        for j, (u, _) in enumerate(points):
            if i == j:
                continue
            a = (a * (-u)) % m
            b = (b * (x - u)) % m
        s = (s + y * a * pow(b, -1, m)) % m
    return s

def M(coffee, v, m):
    a = v[10]
    xs = v[4:7]
    ids = v[7:10]
    bs = v[11:14]
    return [(x, (a * coffee[i] + y) % m) for x, i, y in zip(xs, ids, bs)]

z = Path("output.txt").read_text()

def q(name):
    return re.search(rf"^{name} = (.+)$", z, re.M).group(1).strip()

cup = base64.b64decode(q("c"))
m = int(q("m"))
v = [int(x) for x in q("v").split(",")]
sugar = int(Path("sugar.txt").read_text().strip())

# Recover coffee from one high-precision polynomial evaluation.
mp.mp.dps = 1000
x_s, y_s = re.findall(r"^o\d+: ([^,]+), (.+)$", z, re.M)[0]
x = mp.mpf(x_s)
y = mp.mpf(y_s)

vec = [x ** i for i in range(9)] + [-y]
rel = mp.pslq(vec, tol=mp.mpf("1e-800"), maxcoeff=10**30, maxsteps=10000)

# rel = [a0..a8, -1], and actual P(x) = y => coffee = -a_i
coffee = [-int(t) for t in rel[:-1]]

shares = [(v[0], v[1]), (v[2], v[3])] + M(coffee, v, m)
cream = I(shares, m)

nonce = cup[:12]
ct = cup[12:]
pt = AESGCM(K(coffee, cream, sugar)).decrypt(nonce, ct, A)
print(pt.decode())