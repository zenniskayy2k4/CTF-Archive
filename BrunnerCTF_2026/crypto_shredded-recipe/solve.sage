#!/usr/bin/env sage
# Fast solver for BrunnerCTF shredded-recipe
# Run: sage solve_shredded_fast.sage

from pathlib import Path
import mpmath as mp

OUT = Path('output.txt')
if not OUT.exists():
    OUT = Path('crypto_shredded-recipe/output.txt')

p, a, b, c, d = map(int, OUT.read_text().split())

FLAG_LEN = 54
prefix = b'brunner{'
known_bytes = {i: ch for i, ch in enumerate(prefix)}
known_bytes[FLAG_LEN - 1] = ord('}')

# The source does bytes_to_long(flag[0::3]), bytes_to_long(flag[1::3]), bytes_to_long(flag[2::3]).
# So solve for the three 18-byte shredded chunks directly, not for 45 individual bytes.
known = [0, 0, 0]
center = [0, 0, 0]
CENTER_BYTE = 95  # ord('_'), a good center for CTF flag text

for r in range(3):
    for j in range(18):
        flag_pos = 3 * j + r
        pow256 = 256 ** (17 - j)
        if flag_pos in known_bytes:
            known[r] += known_bytes[flag_pos] * pow256
        else:
            center[r] += CENTER_BYTE * pow256

# Let each chunk be known[i] + center[i] + delta[i].
# Then find a small integer relation:
#   a*dx + b*dy + c*dz - p*k - D = 0
D = (d - (a * (known[0] + center[0]) + b * (known[1] + center[1]) + c * (known[2] + center[2]))) % p

mp.mp.dps = 300
rel = mp.pslq(
    [mp.mpf(a), mp.mpf(b), mp.mpf(c), mp.mpf(-p), mp.mpf(-D)],
    tol=mp.mpf(10) ** -200,
    maxcoeff=2 ** 145,
    maxsteps=10000,
)

if rel is None:
    raise SystemExit('PSLQ failed; try increasing mp.mp.dps to 500')

dx, dy, dz, k, t = map(int, rel)
if t not in (1, -1):
    raise SystemExit('Got relation, but wrong target coefficient: %r' % (rel,))
if t == -1:
    dx, dy, dz, k = -dx, -dy, -dz, -k

chunks = [known[0] + center[0] + dx, known[1] + center[1] + dy, known[2] + center[2] + dz]
flag = bytearray(FLAG_LEN)
for r, val in enumerate(chunks):
    flag[r::3] = int(val).to_bytes(18, 'big')

flag = bytes(flag)
assert flag.startswith(prefix) and flag.endswith(b'}')
assert (a * chunks[0] + b * chunks[1] + c * chunks[2]) % p == d
print(flag.decode())
