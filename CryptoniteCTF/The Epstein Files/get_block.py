from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import binascii
import itertools
import string

# --- CẤU HÌNH ---
key = binascii.unhexlify("3f9c2a7b8d4e1f609a2b3c4d5e6f7081")
# IV cho Block 3 là Ciphertext của Block 2 (875e...)
iv_block3 = binascii.unhexlify("875ecd11a2b331eaccc998fc9ffb3647")
# Ciphertext bị cắt cụt trong PDF
target_partial = binascii.unhexlify("d0adb35e9930")

backend = default_backend()

def encrypt_suffix(suffix_str):
    # Tạo padding PKCS#7 cho block 16 byte
    # Block dự đoán: "koo" (từ block 2) + suffix_str + padding
    # NHƯNG: Block 2 đã giải mã ra "koo" ở cuối.
    # Vậy Block 3 chỉ chứa phần tiếp theo sau "koo".
    
    data = suffix_str.encode()
    pad_len = 16 - len(data)
    if pad_len < 0: return b'\x00' # Quá dài
    
    padded_data = data + bytes([pad_len]) * pad_len
    
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv_block3), backend=backend)
    encryptor = cipher.encryptor()
    return encryptor.update(padded_data) + encryptor.finalize()

print("--- BẮT ĐẦU KIỂM TRA ---")

# 1. Kiểm tra chuỗi tìm thấy trong AD1: "27J8!}"
candidate = "27J8!}"
ct = encrypt_suffix(candidate)
print(f"[?] Thử nghi phạm từ file AD1: '{candidate}'")
print(f"    -> Ciphertext tạo ra: {ct.hex()[:12]}...")
print(f"    -> Ciphertext gốc PDF: {target_partial.hex()}...")

if ct.startswith(target_partial):
    print(f"\n[!!!] CHÍNH XÁC! Flag nằm trong file AD1 trùng khớp với mã hóa PDF.")
    print(f"🚩 FLAG: TACHYON{{PDF_St3g4n0gr4phy_i5_koo{candidate}")
    exit()
else:
    print("    -> Không khớp. Có vẻ '27J8!}' chỉ là chuỗi ngẫu nhiên trong file rác.")

# 2. Brute-force (Dò tìm) dựa trên toán học
print("\n[+] Đang chuyển sang chế độ Brute-force (Vét cạn)...")
# Bộ ký tự: a-z, A-Z, 0-9, ký tự đặc biệt thông dụng
charset = string.ascii_letters + string.digits + "}!_?"

found = False
for length in range(6, 11): # Thử độ dài từ 1 đến 5 ký tự
    print(f"    Đang thử độ dài {length}...", end='\r')
    for p in itertools.product(charset, repeat=length):
        suffix = "".join(p)
        # Chỉ thử những chuỗi kết thúc bằng } hoặc ký tự hợp lý
        if length > 1 and not suffix.endswith("}"): continue
        
        ct = encrypt_suffix(suffix)
        if ct.startswith(target_partial):
            print(f"\n\n[+] TÌM THẤY! Phần đuôi là: '{suffix}'")
            full_flag = f"TACHYON{{PDF_St3g4n0gr4phy_i5_koo{suffix}"
            print("="*50)
            print(f"🚩 FINAL FLAG: {full_flag}")
            print("="*50)
            found = True
            break
    if found: break

if not found:
    print("\n[-] Không tìm thấy. Có thể Flag dài hơn 5 ký tự hoặc chứa ký tự lạ.")
    # Gợi ý thủ công:
    print("\n[!] Gợi ý cuối: Hãy thử ghép 'l}' hoặc '1}' hoặc 'l!}' vào flag và submit thử.")
    print("    TACHYON{PDF_St3g4n0gr4phy_i5_kool}")
    print("    TACHYON{PDF_St3g4n0gr4phy_i5_kool!}")