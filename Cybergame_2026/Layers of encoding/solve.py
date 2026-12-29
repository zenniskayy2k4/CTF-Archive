import base64
import re

raw_data = "53 53 32 51 48 32 55 51 32 55 52 32 53 49 32 51 48 32 53 54 32 53 51 32 53 54 32 52 56 32 55 52 32 55 51 32 52 101 32 52 56 32 54 98 32 55 97 32 54 51 32 54 97 32 52 101 32 54 98 32 53 56 32 51 50 32 55 56 32 55 48 32 54 49 32 55 97 32 52 101 32 54 54 32 52 101 32 52 55 32 51 53 32 54 54 32 52 100 32 52 55 32 51 53 32 55 48 32 52 100 32 52 55 32 51 53 32 51 57"

def solve():
    print("--- Bắt đầu giải mã chuyên sâu ---")
    
    # Lớp 1: Decimal -> String (chứa các mã Hex)
    step1_str = "".join([chr(int(x)) for x in raw_data.split()])
    print(f"[+] Lớp 1 (Kết quả thô):\n{step1_str}\n")

    # Dùng Regex để chỉ lấy các cụm Hex (0-9, a-f) có 2 ký tự
    # Cách này sẽ loại bỏ các ký tự rác như ▼ hay '
    hex_blocks = re.findall(r'[0-9a-fA-F]{2}', step1_str)
    
    # Lớp 2: Hex -> ASCII String (kết quả thường là Base64)
    try:
        step2_str = "".join([chr(int(x, 16)) for x in hex_blocks])
        print(f"[+] Lớp 2 (Hex -> Base64):\n{step2_str}\n")
    except Exception as e:
        print(f"[!] Lỗi ở Lớp 2: {e}")
        return

    # Lớp 3: Base64 -> Flag
    try:
        # Thêm padding '=' nếu thiếu để tránh lỗi Base64
        missing_padding = len(step2_str) % 4
        if missing_padding:
            step2_str += '=' * (4 - missing_padding)
            
        flag = base64.b64decode(step2_str).decode('utf-8')
        print(f"FLAG: {flag}")
    except Exception as e:
        print(f"[!] Lớp 3 (Base64) không ra text trực tiếp. Có thể là: {e}")
        print(f"Dữ liệu thô sau Base64: {base64.b64decode(step2_str)}")

if __name__ == "__main__":
    solve()