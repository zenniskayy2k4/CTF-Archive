from Crypto.Util.number import long_to_bytes
import hashlib

# Các tham số trích xuất từ transcript.json
q = 39624564908008070534493587674237819694855822882032959037438801231544616740249

# Bản ghi 1
h1 = 39526537916973015543272208958439615221353900451395154199305574389686687922295
s1 = 8933477685477814576608824304878348744741322483924567117727928617248234846919

# Bản ghi 2
h2 = 16519499212558506565323832955705042441985034307807034586173809558293586443230
s2 = 12420770682226447016542348386332508522548415181107021955159460969047984505312

sealed_flag_hex = "a199fb310f8573dc23a13063498e795d7c6fcb237239235d0cff500620cd3ebcd52b6eb917b12fbc645885c0952a8c"
sealed_flag = bytes.fromhex(sealed_flag_hex)

# --- Bước 1: Khôi phục Private Key (x) và Nonce (k) ---
ds = (s1 - s2) % q
dh = (h1 - h2) % q
dh_inv = pow(dh, -1, q)

x = (ds * dh_inv) % q
k = (s1 - x * h1) % q

print(f"[+] Tìm thấy Private Key x = {x}")
print(f"[+] Tìm thấy Nonce k = {k}\n")

x_bytes = long_to_bytes(x)
k_bytes = long_to_bytes(k)

# --- Bước 2: Giải mã sealed_flag ---
# Phụ thuộc vào source code ẩn của challenge, flag thường được XOR với keystream từ x hoặc k
# Dưới đây là các kỹ thuật XOR phổ biến nhất:

# Cách 1: XOR trực tiếp với x
flag_xor_x = bytes([sealed_flag[i] ^ x_bytes[i % len(x_bytes)] for i in range(len(sealed_flag))])
if b"0xV01D{" in flag_xor_x:
    print("[!] FLAG (XOR x):", flag_xor_x)

# Cách 2: XOR với SHA256(x)
sha_x = hashlib.sha256(x_bytes).digest()
flag_sha = bytes([sealed_flag[i] ^ sha_x[i % len(sha_x)] for i in range(len(sealed_flag))])
if b"0xV01D{" in flag_sha:
    print("[!] FLAG (XOR SHA256):", flag_sha)

# Cách 3: XOR với SHAKE256 stream sinh ra từ x
shake = hashlib.shake_256()
shake.update(x_bytes)
keystream = shake.digest(len(sealed_flag))
flag_shake = bytes([sealed_flag[i] ^ keystream[i] for i in range(len(sealed_flag))])
if b"0xV01D{" in flag_shake:
    print("[!] FLAG (SHAKE256):", flag_shake)