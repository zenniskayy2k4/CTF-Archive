from pathlib import Path
import struct, collections

MASK = (1 << 64) - 1
G = 0x9e3779b97f4a7c15
C1 = 0xbf58476d1ce4e5b9
C2 = 0x94d049bb133111eb
QCC0 = 0x0867944c73fc1153

def sm(x):
    x = (x + G) & MASK
    x = ((x ^ (x >> 30)) * C1) & MASK
    x = ((x ^ (x >> 27)) * C2) & MASK
    return (x ^ (x >> 31)) & MASK

def mix_state(x):
    x &= MASK
    x = ((x ^ (x >> 30)) * C1) & MASK
    x = ((x ^ (x >> 27)) * C2) & MASK
    return (x ^ (x >> 31)) & MASK

def undo_xor_rshift(y, s):
    x = 0
    for i in range(63, -1, -1):
        bit = (y >> i) & 1
        if i + s < 64:
            bit ^= (x >> (i + s)) & 1
        x |= bit << i
    return x & MASK

INV_C1 = pow(C1, -1, 1 << 64)
INV_C2 = pow(C2, -1, 1 << 64)

def invsm(y):
    x = undo_xor_rshift(y, 31)
    x = (x * INV_C2) & MASK
    x = undo_xor_rshift(x, 27)
    x = (x * INV_C1) & MASK
    x = undo_xor_rshift(x, 30)
    return (x - G) & MASK

def specials(N, master):
    if N <= 11:
        return []
    out = []
    base = master ^ 0x554E4B5343415454
    for k in range(11):
        v = sm(base ^ k) % N
        while v in out:
            v = (v + 173) % N
        out.append(v)
    return out

def make_ab(N, R, master, spec):
    A = [-1] * R
    B = [-1] * R
    sset = set(spec)

    baseA = master ^ 0x7265767065656c31
    for idx in range(N):
        if idx in sset:
            continue
        pos = sm(baseA ^ idx) % R
        while A[pos] != -1 or B[pos] != -1:
            pos = (pos + 0x83) % R
        A[pos] = idx

    baseB = master ^ 0x6766325f7461696c
    for idx in range(len(spec)):
        pos = sm(baseB ^ idx) % R
        while A[pos] != -1 or B[pos] != -1:
            pos = (pos + 0xc1) % R
        B[pos] = idx

    return A, B

def terms_for(i, N, spec, A, B, seed):
    sset = set(spec)

    if A[i] >= 0:
        res = [A[i]]
        x = A[i] + 1
        while x < N and x in sset:
            x += 1
        if x < N:
            res.append(x)
        return res, "A"

    if B[i] >= 0:
        j = B[i]
        return [spec[(j + t) % len(spec)] for t in range(3)], "B"

    deg = (seed & 3) + 2
    x = (seed + G) & MASK
    res = []
    for _ in range(deg):
        res.append(mix_state(x) % N)
        x = (x + G) & MASK
    return res, "G"

b = Path("quiz.oas").read_bytes()
assert (len(b) - 5960) % 328 == 0

N = (len(b) - 5960) // 328
R = 3 * N + 67
sys_len = 64 * (N + 1)

print(f"size={len(b)} N={N} R={R} sys_len={sys_len}")
print(f"records_start=0x{sys_len:x}")

records = b[sys_len:]
assert len(records) == R * 88

seed0 = struct.unpack_from("<Q", records, 0)[0]
master = invsm(seed0) ^ 0x63617073756c6533
qcc8 = master ^ QCC0

print(f"seed0=0x{seed0:016x}")
print(f"master=0x{master:016x}")
print(f"qcc8=0x{qcc8:016x}")

bad = []
for i in range(R):
    got = struct.unpack_from("<Q", records, i * 88)[0]
    exp = sm(master ^ 0x63617073756c6533 ^ i)
    if got != exp:
        bad.append(i)

print("seed_check:", "OK" if not bad else f"BAD first={bad[:5]}")

holes = []
i = 0
while i < len(b):
    if b[i] == 0:
        j = i
        while j < len(b) and b[j] == 0:
            j += 1
        if j - i >= 16:
            holes.append((i, j - i))
        i = j
    else:
        i += 1

print("zero_runs>=16:", len(holes), "total", sum(l for _, l in holes))
print("holes_after_records_start:", [h for h in holes if h[0] >= sys_len][:5])

sys_chunks = b[64:sys_len]
Path("sys_chunks_p18_order.bin").write_bytes(sys_chunks)

damaged_chunks = set()
with open("holes.txt", "w") as f:
    for off, ln in holes:
        f.write(f"{off} {ln}\n")
        a = max(off, 64)
        z = min(off + ln, sys_len)
        if a < z:
            ca = (a - 64) // 64
            cb = (z - 1 - 64) // 64
            damaged_chunks.update(range(ca, cb + 1))

print("damaged_sys_chunks:", len(damaged_chunks))
print("first_damaged_chunks:", sorted(damaged_chunks)[:20])

spec = specials(N, master)
A, B = make_ab(N, R, master, spec)

print("special_count:", len(spec))
print("specials:", spec)
print(
    "A_records:", sum(x >= 0 for x in A),
    "B_records:", sum(x >= 0 for x in B),
    "generic:", R - sum(x >= 0 for x in A) - sum(x >= 0 for x in B),
)

deg_bad = []
type_count = collections.Counter()

for i in range(R):
    seed, q2, q3 = struct.unpack_from("<QQQ", records, i * 88)
    terms, typ = terms_for(i, N, spec, A, B, seed)
    type_count[typ] += 1
    if (q2 ^ sm(seed)) != len(terms):
        deg_bad.append((i, typ, q2 ^ sm(seed), len(terms), terms[:8]))

print("type_count:", dict(type_count))
print("degree_check:", "OK" if not deg_bad else f"BAD first={deg_bad[:5]}")