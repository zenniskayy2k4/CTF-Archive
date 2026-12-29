from Crypto.Util.number import *
import hashlib
import base64
import zlib
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes

X = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476,
     0xC3D2E1F0, 0x76543210, 0xFEDCBA98, 0x89ABCDEF]

def G(a, b):
    d = a
    for i in range(b):
        if i % 4 == 0:
            d = hashlib.sha256(d).digest()
        elif i % 4 == 1:
            d = hashlib.blake2b(d, digest_size=32).digest()
        elif i % 4 == 2:
            d = hashlib.md5(d).digest() * 2
        else:
            d = hashlib.sha1(d).digest() + d[:12]
    return d

def H_inv(ciphertext, key):
    plaintext = bytearray()
    for i, byte_c in enumerate(ciphertext):
        # Đảo ngược bước 3: s ^= X[i % len(X)] & 0xFF
        s = byte_c ^ (X[i % len(X)] & 0xFF)

        # Đảo ngược bước 2: quay trái 3 bit -> quay phải 3 bit
        # s = ((s << 3) | (s >> 5)) & 0xFF  <- Phép quay trái
        # s = ((s >> 3) | (s << 5)) & 0xFF  <- Phép quay phải (đảo ngược)
        s = ((s >> 3) | (s << 5)) & 0xFF

        # Đảo ngược bước 1: s = (t ^ k[i % len(k)])
        s = s ^ key[i % len(key)]

        plaintext.append(s)
    return bytes(plaintext)

# --- BẮT ĐẦU GIẢI MÃ ---

# 1. Thông điệp bị chặn
intercepted_message = "FL6gWSgGl71j8RANN2yzz9XckwawQ8MXqE7IAOVygOclZiHgi161L7s="

# 2. Giải mã Base64 để lấy r2
r2_encrypted = base64.b64decode(intercepted_message)

# 3. Tái tạo lại khóa 'd'
# Từ class Y, ta biết: self.b = b"simple_seed_123"
# và d = G(self.b, 5)
key_seed = b"simple_seed_123"
key_d = G(key_seed, 5)

# 4. Sử dụng H_inv để giải mã r2 với khóa d
flag = H_inv(r2_encrypted, key_d)

# 5. In kết quả
print(f"Bản mã (r2): {r2_encrypted.hex()}")
print(f"Khóa (d):     {key_d.hex()}")
print(f"Flag đã giải mã: {flag.decode()}")