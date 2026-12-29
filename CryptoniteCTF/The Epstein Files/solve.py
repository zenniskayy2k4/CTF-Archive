from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import binascii
import string
import itertools

# --- CẤU HÌNH ---
key = binascii.unhexlify("3f9c2a7b8d4e1f609a2b3c4d5e6f7081")
# IV cho Block 3 chính là Ciphertext của Block 2 (do dùng mode CBC)
iv_block3 = binascii.unhexlify("875ecd11a2b331eaccc998fc9ffb3647")

# Phần ciphertext bị thiếu trong PDF (6 bytes)
target_partial = binascii.unhexlify("d0adb35e9930")

print(f"[*] Đang dò tìm phần đuôi khớp với mã hex: {target_partial.hex()} ...")

# Các ký tự có thể xuất hiện trong Flag
charset = string.ascii_letters + string.digits + "_-!@#$?}."

backend = default_backend()
found = False

# Thử độ dài phần đuôi từ 1 đến 6 ký tự (ví dụ: "}", "1}", "l}")
for length in range(1, 8):
    # Tạo padding chuẩn PKCS#7
    # Block 16 byte. Nếu chữ dài L, thì cần (16-L) byte padding có giá trị (16-L)
    pad_len = 16 - length
    pad_byte = bytes([pad_len]) * pad_len
    
    # Vét cạn mọi tổ hợp ký tự
    for p in itertools.product(charset, repeat=length):
        suffix_str = "".join(p)
        
        # Flag thường kết thúc bằng '}', nên ta ưu tiên
        # Nhưng code này sẽ chạy hết để không bỏ sót
        
        # Tạo Plaintext dự đoán: suffix + padding
        plaintext_block = suffix_str.encode() + pad_byte
        
        # Mã hóa thử
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv_block3), backend=backend)
        encryptor = cipher.encryptor()
        ct_test = encryptor.update(plaintext_block) + encryptor.finalize()
        
        # So sánh 6 byte đầu của kết quả với 6 byte trong PDF
        if ct_test.startswith(target_partial):
            print("\n" + "="*40)
            print(f"[+] TÌM THẤY! Phần đuôi là: '{suffix_str}'")
            print(f"[*] Ciphertext tái tạo : {ct_test.hex()}")
            print(f"[*] Ciphertext trong PDF : {target_partial.hex()}...")
            
            # Ghép Flag hoàn chỉnh
            # Block 1 + Block 2 giải mã ra: TACHYON{PDF_St3g4n0gr4phy_i5_koo
            full_flag = "TACHYON{PDF_St3g4n0gr4phy_i5_koo" + suffix_str
            print(f"\n🚩 FLAG CỦA BẠN: {full_flag}")
            print("="*40)
            found = True
            break
    if found: break

if not found:
    print("[-] Không tìm thấy. Có thể key sai hoặc flag dài hơn dự kiến.")