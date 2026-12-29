#!/usr/bin/env python3
from pathlib import Path
import struct

BIN = Path('Shahinrev').read_bytes() if Path('Shahinrev').exists() else Path('/mnt/data/Shahinrev').read_bytes()

def va2off(va):
    return va - 0x1000 if 0x11db8 <= va < 0x12050 else va

def data(va, n):
    o = va2off(va)
    return BIN[o:o+n]

def rol8(x, n):
    x &= 0xff; n &= 7
    return ((x << n) | (x >> (8 - n))) & 0xff if n else x

def ror8(x, n):
    x &= 0xff; n &= 7
    return ((x >> n) | (x << (8 - n))) & 0xff if n else x

def inv_odd_mod256(a):
    a &= 0xff
    for x in range(256):
        if (a * x) & 0xff == 1:
            return x
    raise ValueError(a)

SBOX   = data(0x10780, 256)
A2138  = data(0x2138, 0x100)
A20F8  = data(0x20f8, 0x100)
A9480  = data(0x9480, 0x3950)
ACE00  = data(0xce00, 0x3950)
A5B00  = data(0x5b00, 0x3950)
A2180  = data(0x2180, 0x3950)
A10880 = data(0x10880, 0x100)
A20C0  = data(0x20c0, 21)

def sub1280_const():
    sizes = [struct.unpack_from('<I', BIN, va2off(0x10890 + 4*i))[0] for i in range(4)]
    q = struct.unpack_from('<Q', BIN, va2off(0x108a0))[0]
    sizes += [q & 0xffffffff, (q >> 32) & 0xffffffff, 0x2d]
    ptrs = [
        struct.unpack_from('<Q', BIN, va2off(0x11dc8))[0], 0x5b00,
        struct.unpack_from('<Q', BIN, va2off(0x11dd0))[0], 0x10880,
        struct.unpack_from('<Q', BIN, va2off(0x11dd8))[0], 0x2140, 0x2100,
    ]
    h = 0x811c9dc5
    for size, ptr in zip(sizes, ptrs):
        for b in data(ptr, size):
            x = ((h ^ b) * 0x1000193) & 0xffffffff
            h = (x ^ (x >> 13)) & 0xffffffff
    return h & 0xff

V52 = sub1280_const()

def init_state(inp8):
    st = list(inp8) + [0] * 45
    st[8] = 0x80
    r8, edx, edi = 0xffffffa0, 9, 0x20
    while True:
        al = A20F8[edx] ^ A2138[edx] ^ (r8 & 0xff)
        val = rol8(SBOX[edi & 0xff], edx) ^ al
        edx += 1
        edi = (edi + 0x17) & 0xffffffff
        r8 = (r8 + 0x29) & 0xffffffff
        st[edx - 1] = val & 0xff
        if edx == 0x35:
            return st

def make_trace():
    v47, v12 = 0, 0xca
    edx, r15, r14 = 0xe2, 0x12, 0x62
    trace = []
    while True:
        ecx = (v12 * 8) & 0xffffffff
        r9 = (v12 * 0x38 + 0xc) & 0xffffffff
        esi = ecx
        ebp = (v12 * 0xf8 + 0x6d) & 0xffffffff
        ebx = (v12 + (((ecx + v12) & 0xffffffff) * 4)) & 0xffffffff
        ebx = (ebx + V52 + 17 * v47) & 0xffffffff
        r11 = (v12 * 0x448 + 0xd0) & 0xffffffff
        r13 = (v12 * 0x68) & 0xffffffff
        r10 = (v12 * 0x98 + 0x1e) & 0xffffffff
        r12 = (v47 + v12 + V52) & 0xffffffff

        tmp = []
        cur_edx, cur_r15, cur_r14 = edx, r15, r14
        while True:
            al = (r13 & 0xff) ^ 0xa7
            al = (al + ebx) & 0xff
            al = rol8(al, r12)
            cl = (((esi >> 2) ^ ebp) ^ 0xb7) & 0xff
            val = rol8(A9480[esi & 0xffffffff], (esi + 3) & 0xff) ^ al ^ cl ^ cur_r14 ^ cur_r15 ^ cur_edx
            tmp.append(val & 0xff)
            if len(tmp) == 8:
                break
            r13 = (r13 + 0xd) & 0xffffffff
            r12 = (r12 + 1) & 0xffffffff
            ebx = (ebx + 0x1d) & 0xffffffff
            ebp = (ebp + 0x1f) & 0xffffffff
            esi = (esi + 1) & 0xffffffff
            cur_r14 = ACE00[r11 % 0x3950]; r11 = (r11 + 0x89) & 0xffffffff
            cur_r15 = A5B00[r10 % 0x3950]; r10 = (r10 + 0x13) & 0xffffffff
            cur_edx = A2180[r9 % 0x3950]; r9 = (r9 + 7) & 0xffffffff

        b0, b1, b2, b3, k, _, b6, b7 = tmp
        v38 = (7 * v47 + v12 + 2 * (v12 + 8 * v12) + 45) % 53
        i = (v38 + b1) % 53
        j = (v38 + b2) % 53
        try:
            op = A10880[:15].index(b0) + 1
        except ValueError:
            raise RuntimeError('bad trace')
        if op == 15:
            break
        trace.append((op, i, j, k, tmp, v38))
        v12 = ((((v12 >> 3) ^ (v47 + 8*v47 + 5*V52 + 4919 + 17*v12)) & 0xffff) ^ (b6 | (b7 << 8))) & 0xffffffff
        v47 += 1
        r14 = ACE00[(0x448 * v12 + 0x47) % 0x3950]
        r15 = A5B00[(0x98 * v12 + 0xb) % 0x3950]
        edx = A2180[(0x38 * v12 + 5) % 0x3950]
    return trace

trace = make_trace()

# Last op13 block fixes all 53 bytes before hashing.
target = [None] * 53
for op, i, _j, k, _tmp, _v38 in trace:
    if op == 13:
        target[i] = k
assert all(x is not None for x in target)

st = target[:]
inv_sbox = [0] * 256
for i, b in enumerate(SBOX):
    inv_sbox[b] = i

# Invert VM up to the final op13 block. All mutating opcodes are bijective.
for op, i, j, k, tmp, v38 in reversed(trace[:1098]):
    if op in (1, 30, 13):
        pass
    elif op == 2:
        st[i] ^= st[j]
    elif op == 3:
        st[i] = (st[i] - st[j]) & 0xff
    elif op == 4:
        st[i] = (st[i] + st[j]) & 0xff
    elif op == 5:
        st[i] ^= k
    elif op == 6:
        st[i] = (st[i] - k) & 0xff
    elif op == 7:
        st[i] = ror8(st[i], k)
    elif op == 8:
        st[i] = rol8(st[i], k)
    elif op == 9:
        st[i] = (st[i] * inv_odd_mod256(k | 1)) & 0xff
    elif op == 10:
        st[i] = inv_sbox[st[i]]
    elif op == 11:
        st[i], st[j] = st[j], st[i]
    elif op == 12:
        shift = k ^ ((v38 + tmp[3]) % 53)
        st[i] ^= rol8((k + st[j]) & 0xff, shift)
    else:
        raise RuntimeError(op)

inp = bytes(st[:8])
assert init_state(inp)[8:] == st[8:]
print('V1t{' + inp.hex() + '}')
