import struct

with open('extracted.bin', 'rb') as f:
    data = f.read()

# 1. Tìm JPEG/PNG magic bytes trực tiếp
print("=== Tìm file signatures ===")
signatures = {
    b'\xff\xd8\xff': 'JPEG',
    b'\x89PNG': 'PNG',
    b'PK\x03\x04': 'ZIP',
    b'%PDF': 'PDF',
    b'\x1f\x8b': 'GZIP',
}
for sig, name in signatures.items():
    idx = data.find(sig)
    if idx != -1:
        print(f"Found {name} at offset {idx}")

# 2. XOR với controlbyte 'O' = 0x4F
print("\n=== XOR với key 0x4F ('O') ===")
xored = bytes(b ^ 0x4F for b in data)
for sig, name in signatures.items():
    idx = xored.find(sig)
    if idx != -1:
        print(f"Found {name} at offset {idx} after XOR!")
        # Extract file từ offset đó
        with open(f'found_{name.lower()}.bin', 'wb') as f:
            f.write(xored[idx:])
        print(f"Saved to found_{name.lower()}.bin")

# 3. Tìm CIT{ sau XOR
if b'CIT{' in xored:
    s = xored.index(b'CIT{')
    print("FLAG:", xored[s:xored.index(b'}',s)+1].decode())

# 4. Thử tất cả single-byte XOR keys
print("\n=== Brute force XOR ===")
for key in range(256):
    xored = bytes(b ^ key for b in data)
    if b'CIT{' in xored:
        s = xored.index(b'CIT{')
        print(f"KEY=0x{key:02x}: {xored[s:xored.index(b'}',s)+1]}")
    for sig, name in signatures.items():
        if xored.startswith(sig):
            print(f"KEY=0x{key:02x} → starts with {name}!")