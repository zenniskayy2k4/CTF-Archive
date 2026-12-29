import base64
import re
from Cryptodome.Cipher import AES

# 1. Thông tin trích xuất từ bộ nhớ (đã xác nhận chính xác)
ENCK_B64 = "Ddf4BCsshqFHJxXPr5X6MLPOGtITAmXK3drAqeZoFBU="
ENCV_B64 = "xXpGwuoqihg/QHFTM2yMxA=="
ENCD_B64 = "S4wX8ml7/f9C2ffc8vENqtWw8Bko1RAhCwLLG4vvjeT2iJ26nfeMzWEyx/HlK1KmOhIrSMoWtmgu2OKMtTtUXddZDQ87FTEXIqghzCL6ErnC1+GwpSfzCDr9woKXj5IzcU2C/Ft5u705bY3b6/Z/Q/N6MPLXV55pLzIDnO1nvtja123WWwH54O4mnyWNspt5"

def solve_forensic():
    try:
        # Giải mã các giá trị Base64
        key = base64.b64decode(ENCK_B64)
        iv = base64.b64decode(ENCV_B64)
        ciphertext = base64.b64decode(ENCD_B64)

        # Khởi tạo AES với chế độ CBC (phổ biến trong PowerShell mã hóa)
        cipher = AES.new(key, AES.MODE_CBC, iv)
        
        # Giải mã dữ liệu
        decrypted_bytes = cipher.decrypt(ciphertext)
        
        # Chuyển đổi bytes sang chuỗi văn bản (dùng latin-1 để tránh lỗi ký tự đặc biệt)
        # Vì file chứa header giả JFIF và các ký tự Null, chúng ta sẽ làm sạch nó.
        decrypted_text = decrypted_bytes.decode('latin-1', errors='ignore')

        # 2. Tự động tìm Flag bằng Regex
        flag_match = re.search(r'utflag\{.*?\}', decrypted_text)
        
        if flag_match:
            flag = flag_match.group(0)
            print(f"\n[+]FLAG: {flag}")
        else:
            print("\n[-] Không tìm thấy định dạng utflag{...} trong dữ liệu.")

        # 3. Lưu kết quả ra file văn bản để kiểm tra toàn bộ nội dung
        with open("decrypted_flag.txt", "w", encoding="utf-8") as f:
            f.write(decrypted_text)

    except Exception as e:
        print(f"\n[-] Lỗi trong quá trình xử lý: {e}")

if __name__ == "__main__":
    solve_forensic()