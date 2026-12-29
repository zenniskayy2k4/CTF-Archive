import hashlib
import os

def get_sha256(data):
    return hashlib.sha256(data).digest()

# 1. Thu thập mảnh 1, 2, 3 (Alpha, Bravo, Charlie)
xor_key = open('orphans/orphan_20', 'rb').read()
fragments = {}
for i in range(21, 32):
    with open(f'orphans/orphan_{i}', 'rb') as f:
        d = f.read()
        if d.startswith(b'TLM'):
            seq, pad = d[4], d[5]
            # Data = Header(7) + Padding (thường là 17)
            enc_data = d[7 + pad:] 
            dec = bytes([enc_data[j] ^ xor_key[j % len(xor_key)] for j in range(len(enc_data))])
            fragments[seq] = dec

# 2. Thử các tổ hợp nav.bc và ID
seed = open('orphans/orphan_17', 'rb').read()
target_prefix = "e3c89938"

# Danh sách ID tiềm năng "siêu cấp"
possible_ids = [
    b"Oy#'+BRO-1337", 
    b"9*3$\"BRO-1337", 
    b"Oy#'+9*3$\"BRO-1337",
    b"ASTRA-9-BRO-1337",
    b"BRO-1337",
    b"ASTRA-9",
    b"mfUaBRO-1337"
]

def solve():
    # Thử ghép 3 mảnh (theo debrief) và thử cả ghép tất cả 11 mảnh
    for count in [3, 11]:
        try:
            nav_bc = b"".join([fragments[i] for i in range(1, count + 1)])
            hash_nav = get_sha256(nav_bc)
            
            for mid in possible_ids:
                # Công thức Ghidra: Seed(32) + ID + HashNav(32)
                buffer = seed + mid + hash_nav
                key = get_sha256(buffer)
                
                if key[:4].hex() == target_prefix:
                    print(f"\n[!!!] KHỚP MẬT MÃ!")
                    print(f"ID: {mid.decode(errors='ignore')}")
                    print(f"Nav: {count} fragments")
                    
                    payload = open('orphans/orphan_32', 'rb').read()
                    flag = bytes([payload[i] ^ key[i % 32] for i in range(len(payload))])
                    print("\n" + "="*50)
                    print(f"FLAG: {flag.decode(errors='ignore').strip()}")
                    print("="*50)
                    return
        except KeyError: continue

solve()