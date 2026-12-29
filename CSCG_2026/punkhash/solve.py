from sage.all import *
import json
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

# 1. Load dữ liệu
with open('data.json', 'r') as f:
    data = json.load(f)

p = data['p']
factors = data['factors']
h = data['hash']
enc_flag = bytes.fromhex(data['enc_flag'])

n = len(factors)
shift = 127
# sum(f_i * (y_i + shift)) = h  => sum(f_i * y_i) = h - shift * sum(f_i)
new_h = (h - shift * sum(factors)) % p

# 2. Xây dựng Lattice với Trọng số (Weighting)
# W cần phải lớn hơn căn bậc hai của n * 127^2 để ép cột hash về 0
W = 2**160 

M = Matrix(ZZ, n + 2, n + 2)
for i in range(n):
    M[i, i] = 1
    M[i, n+1] = factors[i] * W

M[n, n] = 1 # Cột này đại diện cho biến t (phải bằng 1 hoặc -1)
M[n, n+1] = -new_h * W
M[n+1, n+1] = p * W

# 3. Chạy LLL
print("[*] Đang tính toán Lattice...")
L = M.LLL()

for row in L:
    # Chúng ta tìm vector có dạng (y0, y1, ..., yn-1, 1, 0) hoặc (-y0, ..., -1, 0)
    if abs(row[n]) == 1:
        sign = int(row[n])
        # Phục hồi x_i = (y_i * sign) + shift
        res = [int(row[i] * sign + shift) for i in range(n)]
        
        # Kiểm tra xem các giá trị có nằm trong khoảng 1 byte (0-255) không
        if all(0 <= x <= 255 for x in res):
            key = bytes(res)
            print(f"[+] Tìm thấy Key tiềm năng: {key.hex()}")
            
            # 4. Giải mã AES
            try:
                cipher = AES.new(key, AES.MODE_ECB)
                decrypted = cipher.decrypt(enc_flag)
                # In thử 16 byte đầu để kiểm tra nếu unpad lỗi
                print(f"[*] Raw decrypted: {decrypted[:32].hex()}")
                flag = unpad(decrypted, 16)
                print(f"\n[!] FLAG: {flag.decode()}")
                exit(0)
            except Exception as e:
                print(f"[-] Thử key thất bại: {e}")
                continue

print("[-] Không tìm thấy key phù hợp trong các vector ngắn nhất.")