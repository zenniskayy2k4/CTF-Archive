import struct

def decrypt(v, k):
    v0, v1 = v
    delta = 0x9e3779b9
    s = (delta * 32) & 0xffffffff
    for _ in range(32):
        v1 = (v1 - (((v0 << 4) + k[2]) ^ (v0 + s) ^ ((v0 >> 5) + k[3]))) & 0xffffffff
        v0 = (v0 - (((v1 << 4) + k[0]) ^ (v1 + s) ^ ((v1 >> 5) + k[1]))) & 0xffffffff
        s = (s - delta) & 0xffffffff
    return v0, v1

key_bytes = b"tiny_encrypt_key"
key = struct.unpack("<4I", key_bytes)

# Ciphertext 34 bytes bạn đã lấy
ciphertext_hex = "38755bcb44d2be5d969c5643ea9806754a4813e6d4e88e4f72708bffdc99f876c5c9"
ct_bytes = bytes.fromhex(ciphertext_hex)

# Giải mã 4 block đầu (32 bytes)
flag_result = b""
for i in range(0, 32, 8):
    v = struct.unpack("<2I", ct_bytes[i:i+8])
    dec_v = decrypt(v, key)
    flag_result += struct.pack("<2I", *dec_v)

# Thử giải mã block cuối bằng cách đệm 0 (Kết quả sẽ bị sai 2 byte cuối)
last_block_raw = ct_bytes[32:] + b"\x00" * 6 
v_last = struct.unpack("<2I", last_block_raw)
dec_last = decrypt(v_last, key)
flag_last = struct.pack("<2I", *dec_last)

print(f"Flag: {flag_result.decode(errors='ignore')}")