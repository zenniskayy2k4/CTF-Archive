import requests
import sys

# [!] NHỚ F5 TRÊN WEB ĐỂ LẤY SEED MỚI NẾU SEED CŨ BỊ HẾT HẠN NHÉ
seed = "d875d8f9a00fd9e524e42aa860d23711877f9a7c50abeab4d401c370ec809d70"
url = f"https://hackforachangeruntime.vercel.app/api/food-voucher-manifest?seed={seed}&action=manifest"

def encrypt(text_data):
    try:
        res = requests.post(url, json={"note": text_data})
        data = res.json()
        
        # Bắt đúng từ khóa "cipher_hex" mà Server trả về
        if 'cipher_hex' in data:
            return data['cipher_hex']
        elif 'ciphertext' in data:
            return data['ciphertext']
        else:
            print(f"\n[!] Lỗi từ Server: {data}")
            return None
    except Exception as e:
        print(f"\n[!] Lỗi kết nối API: {e}")
        return None

# --- BƯỚC 1: KIỂM TRA KẾT NỐI ---
print("[*] Đang kiểm tra kết nối tới Server...")
test_res = encrypt("A")
if not test_res:
    print("[-] Script dừng hoạt động. Nếu lỗi 'timed out', hãy F5 web lấy Seed mới!")
    sys.exit()

print(f"[+] Kết nối thành công! Ciphertext mẫu: {test_res[:16]}...")
print("[*] Bắt đầu tấn công AES-ECB Byte-at-a-Time (Mất khoảng 30s - 1 phút)...\n")

# --- BƯỚC 2: TẤN CÔNG BYTE-AT-A-TIME ---
secret = ""
charset = "0123456789abcdef"

for i in range(32):
    # Tính độ dài Padding
    prefix_len = 15 - (i % 16)
    prefix = "A" * prefix_len
    
    # Lấy Block đích từ Server
    target_ct = encrypt(prefix)
    if not target_ct:
        break
        
    block_idx = i // 16
    target_block = target_ct[block_idx*32 : (block_idx+1)*32]
    
    found = False
    # Thử từng chữ cái Hex
    for c in charset:
        guess_payload = prefix + secret + c
        guess_ct = encrypt(guess_payload)
        
        if not guess_ct:
            continue
            
        guess_block = guess_ct[block_idx*32 : (block_idx+1)*32]
        
        # Kiểm tra sự trùng khớp của 2 block
        if guess_block == target_block:
            secret += c
            sys.stdout.write(f"\r[*] Đang giải mã: {secret}")
            sys.stdout.flush()
            found = True
            break
            
    if not found:
        print("\n[-] Không tìm ra ký tự tiếp theo. Thuật toán bị lệch khối.")
        break

if len(secret) == 32:
    print(f"\n\nPROOF CODE: {secret}")