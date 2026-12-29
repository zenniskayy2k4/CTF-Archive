import math
import re
from params import n, o, p, q, r

# 1. Tìm các thừa số nguyên tố thực sự bằng cách lấy Ước chung lớn nhất (GCD)
P_real = math.gcd(n, o - p)
Q_real = math.gcd(n, q - r)

def extract_flag(factor, name):
    # 2. Chuyển đổi số nguyên thành bytes
    # Sử dụng bit_length để đảm bảo kích thước byte chính xác
    byte_len = (factor.bit_length() + 7) // 8
    b_data = factor.to_bytes(byte_len, byteorder='big')
    
    # 3. Dùng Regex để tìm flag
    match = re.search(rb"dach2026\{.*?\}", b_data)
    if match:
        print(f"Flag: {match.group().decode()}")
        return True
    return False

if not extract_flag(P_real, "P"):
    extract_flag(Q_real, "Q")