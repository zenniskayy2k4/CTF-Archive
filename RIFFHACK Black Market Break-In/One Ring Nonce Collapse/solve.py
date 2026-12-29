import requests
import hashlib
import ecdsa
from Crypto.Util.number import inverse

BASE_URL = "http://68.183.115.36:5000"

# --- THÔNG SỐ TỪ SERVER ---
n = 115792089237316195423570985008687907852837564279074904382605163141518161494337
unknown_bits = 20

# Dữ liệu từ Request 1
h1 = 76006301185260778668018125389537199261784959593262625995583506994156173261075
r1 = 51541929349132476247075615717751818698082812686444835589446475190810555165395
s1 = 8609878226701916488191845089920717925844020155025795279216123108648246085408
m1_msb = 63381290619275311976262810858203246817218314275141891469518490378011550

# Dữ liệu từ Request 2
h2 = 109846663968455311438838666576052065664603664236426206540579533615125680206008
r2 = 112687149696772268740824809494711594517883236310255099369223372568492219732346
s2 = 30820241026535346068526073294203750411339422896193984288420709184721262102757
m2_msb = 18359832843900832525720936477273948471619322843645423648943900265411321

print(f"[*] Bắt đầu Brute-force vét cạn {1 << unknown_bits} trường hợp...")

r1_inv = inverse(r1, n)
s2_inv = inverse(s2, n)
d_found = None

# --- BƯỚC 1: BRUTE-FORCE TÌM PRIVATE KEY ---
for x in range(1 << unknown_bits):
    # Dịch bit trái 20 rồi cộng với x (20 bit cuối)
    k1 = (m1_msb << unknown_bits) + x
    
    # Tính d
    d = ((s1 * k1 - h1) * r1_inv) % n
    
    # Kiểm tra d bằng cách tính ngược lại k2
    k2 = ((h2 + d * r2) * s2_inv) % n
    
    # So sánh phần đầu của k2 với m2_msb server cho
    if (k2 >> unknown_bits) == m2_msb:
        print(f"[+] TÌM THẤY PRIVATE KEY (d)!\n[+] d = {d}\n")
        d_found = d
        break

if not d_found:
    print("[-] Không tìm thấy Private Key. Kiểm tra lại dữ liệu đầu vào.")
    exit()

# --- BƯỚC 2: KÝ THÔNG ĐIỆP GIẢ MẠO ---
target_msg = b"one ring to rule them all"
print(f"[*] Đang dùng d để ký thông điệp: '{target_msg.decode()}'...")

# Nạp khóa bí mật vào thư viện ECDSA
sk = ecdsa.SigningKey.from_secret_exponent(d_found, curve=ecdsa.SECP256k1)
# Ký và trích xuất trực tiếp ra chuỗi byte
sig = sk.sign_deterministic(target_msg, hashfunc=hashlib.sha256, sigencode=ecdsa.util.sigencode_string)

# Theo chuẩn SECP256k1, 64 bytes chữ ký được chia đôi thành 32 bytes r và 32 bytes s
r_forged = int.from_bytes(sig[:32], 'big')
s_forged = int.from_bytes(sig[32:], 'big')

print(f"[+] Chữ ký r giả mạo: {r_forged}")
print(f"[+] Chữ ký s giả mạo: {s_forged}\n")

# --- BƯỚC 3: GỬI LÊN SERVER LẤY FLAG ---
# Lưu ý: Cấu trúc JSON verify có thể cần số int hoặc string, nếu lỗi 400 bạn thử đổi r_forged thành str(r_forged)
verify_payload = {
    "message": target_msg.decode(),
    "r": r_forged, 
    "s": s_forged
}

print("[*] Bắn payload lên /verify...")
res_verify = requests.post(f"{BASE_URL}/verify", json=verify_payload)

print(f"Status Verify: {res_verify.status_code}")
print(f"Response Verify (FLAG): \n{res_verify.text}")