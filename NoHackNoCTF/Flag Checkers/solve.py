from pathlib import Path

bin_path = "flag_checkers"
p = Path(bin_path).read_bytes()

DATA_VA = 0x402000
DATA_OFF = 0x2000

def va(addr, n):
    return p[DATA_OFF + (addr - DATA_VA): DATA_OFF + (addr - DATA_VA) + n]

MASK = 0xffffffff

keys = [
    int.from_bytes(va(0x402020 + i * 4, 4), "little") ^ 0xa5a5a5a5
    for i in range(6)
]

sboxes = [va(0x402080 + 0x100 * i, 0x100) for i in range(4)]
target = va(0x402480, 0x88)

def rol32(x, r):
    r &= 31
    return ((x << r) | (x >> (32 - r))) & MASK

def sub_bytes(x, s):
    return (
        s[x & 0xff]
        | (s[(x >> 8) & 0xff] << 8)
        | (s[(x >> 16) & 0xff] << 16)
        | (s[(x >> 24) & 0xff] << 24)
    )

def F(i, x):
    sbox_id = (3 * i + 1) & 3
    rot = ((7 * i + 3) % 31) + 1
    return rol32(sub_bytes(x, sboxes[sbox_id]), rot)

def decrypt_block(c):
    L = (c >> 32) & MASK
    R = c & MASK

    for i in range(14, -1, -1):
        old_R = L
        k = (keys[i % 6] ^ (((i + 1) * 0x9e3779b9) & MASK)) & MASK
        old_L = R ^ F(i, old_R ^ k)
        L, R = old_L & MASK, old_R & MASK

    return (L << 32) | R

iv = 0x0f1e2d3c4b5a6978
prev = iv
plain = b""

for i in range(0, len(target), 8):
    c = int.from_bytes(target[i:i + 8], "big")
    x = decrypt_block(c)
    block = x ^ prev
    plain += block.to_bytes(8, "big")
    prev = c

print(plain.rstrip(b"\x00").decode())