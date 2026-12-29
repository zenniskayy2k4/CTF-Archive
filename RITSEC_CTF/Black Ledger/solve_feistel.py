import struct
import sys

with open("dump.txt", 'r') as f:
    lines = f.readlines()

mem = {}
current_addr = None
import re
for line in lines:
    if "XREF" in line and not re.match(r'^\s*[0-9a-f]{8}', line, re.IGNORECASE):
        continue
    addr_match = re.match(r'^\s*([0-9a-f]{8})\s+(.*)', line, re.IGNORECASE)
    if addr_match:
        current_addr = int(addr_match.group(1), 16)
        rest = addr_match.group(2)
    else:
        if current_addr is None: continue
        rest = line.strip()
    bytes_match = re.match(r'^([0-9a-fA-F]{2}(?:\s+[0-9a-fA-F]{2})*)(?:\s|$)', rest)
    if bytes_match:
        b_list = [int(x, 16) for x in bytes_match.group(1).split()]
        for b in b_list:
            mem[current_addr] = b
            current_addr += 1

def get_bytes(addr, size):
    return bytes([mem[addr + i] for i in range(size)])

sbox1 = get_bytes(0x004010e0, 256)
sbox2 = get_bytes(0x004011e0, 256)

def ROL(x, n):
    n &= 0x1f
    return ((x << n) | (x >> (32 - n))) & 0xffffffff

def FUN_00400f40(x, sbox):
    return (sbox[(x >> 16) & 0xff] << 16) | \
           (sbox[(x >> 8) & 0xff] << 8) | \
           (sbox[x & 0xff]) | \
           (sbox[(x >> 24) & 0xff] << 24)

def FUN_00400f80(p1, p2, p3, p4, sbox1, sbox2):
    v2 = FUN_00400f40(ROL(p1 ^ p2, p4[0]), sbox1)
    v1 = (v2 + p3) & 0xffffffff
    v2 = FUN_00400f40(ROL(p2, p4[2]) ^ v1 ^ ROL(v1, p4[1]), sbox2)
    v1 = (ROL(p3, p4[3]) + v2) & 0xffffffff
    return ROL(v1, p4[4]) ^ v1

K = struct.unpack('<40I', get_bytes(0x004013c0, 160))
K_bytes = get_bytes(0x00401460, 100)

exp = struct.unpack('<4I', get_bytes(0x402710, 16))

# Let's try all mappings of X0, X1, X2, X3 to exp[0..3]
import itertools

for perm in itertools.permutations([0,1,2,3]):
    X0_new = exp[perm[0]]
    X1_new = exp[perm[1]]
    X2 = exp[perm[2]]
    X3 = exp[perm[3]]
    
    for rnd in range(9, -1, -1):
        k_idx = rnd * 4
        kb_idx = rnd * 10
        F1 = FUN_00400f80(X2, K[k_idx], K[k_idx+2], K_bytes[kb_idx:kb_idx+10], sbox1, sbox2)
        F2 = FUN_00400f80(X3, K[k_idx+1], K[k_idx+3], K_bytes[kb_idx+5:kb_idx+10], sbox1, sbox2)
        X0 = X0_new ^ F1
        X1 = X1_new ^ F2
        
        if rnd > 0:
            X0_new = X2
            X1_new = X3
            X2 = X0
            X3 = X1
    # Check if X2, X3 or X0, X1 form ASCII that makes sense
    try:
        bs = struct.pack('<II', X2, X3)
        if all(0x20 <= b <= 0x7e for b in bs):
            print(f"Match found! perm={perm} {bs}")
    except:
        pass
        
    try:
        bs = struct.pack('<II', X0, X1)
        if all(0x20 <= b <= 0x7e for b in bs):
            print(f"Match found! (X0X1) perm={perm} {bs}")
    except:
        pass

