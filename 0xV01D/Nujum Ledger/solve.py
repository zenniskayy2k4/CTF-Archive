import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# 1. Khai báo các thông số từ đề bài
n = int("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)

# Chữ ký 1
z1 = int("d2ecc87d87f462da22d96a5cc47a39c17a1a4f2a9c7e2541b10a4e24bb450976", 16)
r = int("0f9e421557283d32d785bce51a2760fde38f05ac34a0ed9bd24d6e99c8573524", 16)
s1 = int("32bf2def3b350b53ae65facf8243594890972a029fe15dc1846bd774f438e72c", 16)

# Chữ ký 2
z2 = int("06a6ce29172cafdbf5b6b4bc40f4ff67e330da074bb63f8ebd2dca1ec44cb4ef", 16)
s2 = int("cc672f762b1a88c488e21c674aab784eb69b31b83f90cace0c759ae5a2411f44", 16)

# 2. Khôi phục Private Key d theo công thức toán học
num = (s2 * z1 - s1 * z2) % n
den = (r * (s1 - s2)) % n
d = (num * pow(den, -1, n)) % n

print(f"Private Key d: {hex(d)[2:].zfill(64)}")

# 3. Tạo khoá giải mã bằng cách lấy SHA-256 của d
private_key_bytes = bytes.fromhex(hex(d)[2:].zfill(64))
aes_key = hashlib.sha256(private_key_bytes).digest()

# 4. Giải mã dữ liệu AES-GCM
nonce = bytes.fromhex("c18b308fc4503e72c3600ab4")
tag = bytes.fromhex("1738fbfc5386aba70209a735d476d33c")
ciphertext = bytes.fromhex("1c0b3a4455670a02995310e79ec9b0043521cbcee8375d09f588262c6501f109465eab1cc23504a4b6ca965a092c")
aad = b"fog-signer-v1"

try:
    aesgcm = AESGCM(aes_key)
    # Thư viện cryptography yêu cầu truyền ciphertext nối liền với tag
    plaintext = aesgcm.decrypt(nonce, ciphertext + tag, aad)
    print(f"\nFlag: {plaintext.decode()}")
except Exception as e:
    print(f"[-] Giải mã thất bại: {e}")