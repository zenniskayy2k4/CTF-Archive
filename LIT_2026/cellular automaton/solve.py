#!/usr/bin/env python3

target_hex = "652b481a7c203a240b244f045b365f090016050e58227d270b37"
target = bytes.fromhex(target_hex)

N = 26 * 8

def bytes_to_bits(data):
    bits = []
    for b in data:
        for i in range(8):
            bits.append((b >> (7 - i)) & 1)
    return bits

def int_to_bytes(x):
    out = bytearray(26)
    for i in range(N):
        bit = (x >> i) & 1
        out[i // 8] |= bit << (7 - i % 8)
    return bytes(out)

ybits = bytes_to_bits(target)

# Build equations:
# y[k] = x[(k + 32) % N] xor x[(k - 32) % N]
rows = []
for k, y in enumerate(ybits):
    mask = (1 << ((k + 32) % N)) | (1 << ((k - 32) % N))
    rows.append(mask | (y << N))

# Gaussian elimination over GF(2)
pivots = []
r = 0

for col in range(N):
    pivot = None
    for i in range(r, len(rows)):
        if (rows[i] >> col) & 1:
            pivot = i
            break

    if pivot is None:
        continue

    rows[r], rows[pivot] = rows[pivot], rows[r]

    for i in range(len(rows)):
        if i != r and ((rows[i] >> col) & 1):
            rows[i] ^= rows[r]

    pivots.append(col)
    r += 1

free_cols = [c for c in range(N) if c not in pivots]

# particular solution with free variables = 0
base = 0
for i, col in enumerate(pivots):
    if (rows[i] >> N) & 1:
        base |= 1 << col

# basis for free variables
basis = []
for fc in free_cols:
    v = 1 << fc
    for i, col in enumerate(pivots):
        if (rows[i] >> fc) & 1:
            v |= 1 << col
    basis.append(v)

print(f"rank = {len(pivots)}, free = {len(free_cols)}")

for mask in range(1 << len(basis)):
    x = base
    for i, b in enumerate(basis):
        if (mask >> i) & 1:
            x ^= b

    candidate = int_to_bytes(x)

    if candidate.startswith(b"LITCTF{") and candidate.endswith(b"}"):
        print(candidate.decode())