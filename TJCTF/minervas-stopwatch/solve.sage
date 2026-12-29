import csv
import hashlib
from Crypto.Cipher import AES
from Crypto.Util import Counter
from Crypto.Util.number import long_to_bytes
from sage.all import *

# 1. Khởi tạo tham số đường cong P-256
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
a = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc
b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
E = EllipticCurve(GF(p), [a, b])
G = E(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296, 
      0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
n = E.order()

# Public key từ đề bài
Qx = 0xa51b379a175d3a2593d698e47379becb0c1a541357bca5aa8324edf182a7ac44
Qy = 0x00c4b6868e9610c21282b31fb59d988f842fa4179ce9803c84de2501391cc656
Q = E(Qx, Qy)

# 2. Đọc và lọc file trace.csv
traces = []
with open('trace.csv', 'r') as f:
    reader = csv.reader(f)
    next(reader) # Bỏ qua header
    for row in reader:
        elapsed = int(row[5])
        h = int(row[2], 16)
        r = int(row[3], 16)
        s = int(row[4], 16)
        traces.append((elapsed, h, r, s))

# Lấy 6 chữ ký có thời gian nhỏ nhất (k có bit-length siêu nhỏ)
traces.sort(key=lambda x: x[0])
fastest = traces[:6]

# 3. Thiết lập HNP/CVP trên lưới
M = len(fastest)
L = matrix(ZZ, M+2, M+2)

B = 2**140   # Khoảng giới hạn cực kỳ an toàn cho 6 chữ ký siêu ngắn này
K = 2**256
W = K // B

for i in range(M):
    elapsed, h, r, s = fastest[i]
    inv_s = inverse_mod(s, n)
    t = (r * inv_s) % n
    u = (h * inv_s) % n
    
    L[i, i] = n * W
    L[M, i] = t * W
    L[M+1, i] = (u - B//2) * W

L[M, M] = 1
L[M+1, M+1] = 2**255

print("[*] Đang chạy LLL để tìm Private Key...")
L_red = L.LLL()

found_d = None
for row in L_red:
    val = row[M]
    for d_cand in [int(val) % n, int(-val) % n]:
        if d_cand > 0:
            if d_cand * G == Q:
                found_d = d_cand
                break
    if found_d:
        break

if not found_d:
    print("[-] Không tìm thấy khóa riêng tư, vui lòng kiểm tra lại cấu hình lattice.")
else:
    print(f"[+] Tìm thấy Private Key (d):\n    {hex(found_d)}")

    # 4. Giải mã Flag
    enc_hex = "dd2cd0de3cd889b3f09660cd3170ec4b05d6d3831f5edb423f4202b03a05482c73de60"
    enc = bytes.fromhex(enc_hex)
    iv = enc[:16]
    ct = enc[16:]
    
    d_bytes = long_to_bytes(found_d)
    
    # Dự đoán một số cơ chế chuyển d thành key phổ biến trong CTF
    keys = [
        hashlib.sha256(d_bytes).digest(),
        hashlib.sha256(hex(found_d)[2:].encode()).digest(),
        d_bytes.rjust(32, b'\0')
    ]
    
    print("[*] Đang thử giải mã AES...")
    for key in keys:
        # AES-CTR
        try:
            ctr = Counter.new(128, initial_value=int.from_bytes(iv, 'big'))
            cipher = AES.new(key, AES.MODE_CTR, counter=ctr)
            pt = cipher.decrypt(ct)
            if b'{' in pt or b'CTF' in pt:
                print(f"[+] Flag (AES-CTR): {pt.decode(errors='ignore')}")
        except Exception: pass
        
        # AES-CFB
        try:
            cipher = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128)
            pt = cipher.decrypt(ct)
            if b'{' in pt or b'CTF' in pt:
                print(f"[+] Flag (AES-CFB): {pt.decode(errors='ignore')}")
        except Exception: pass