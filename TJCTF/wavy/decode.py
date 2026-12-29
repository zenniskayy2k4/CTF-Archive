from pathlib import Path
from itertools import cycle

# Thông số từ đề bài
M = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f
base_val = 0x1337C0DE
frequency_key = 10**25

def fast_chebyshev(x, n, p):
    """Tính T_n(x) mod p trong O(log n)"""
    a, b = 1, x
    for bit in bin(n)[2:]:
        if bit == '0':
            b = (2 * a * b - x) % p
            a = (2 * a * a - 1) % p
        else:
            a = (2 * a * b - x) % p
            b = (2 * b * b - 1) % p
    return a

# 1. Tính toán secret key
secret_val = fast_chebyshev(base_val, frequency_key, M)

# 2. Chuyển sang bytes (Dùng to_bytes để giữ nguyên 32 bytes, tránh lệch alignment)
# Nếu challenge thực sự dùng long_to_bytes thì ta sẽ thử cả hai
secret_bytes = secret_val.to_bytes(32, 'big')

# 3. Đọc file mã hóa
try:
    flag_enc = Path("flag.enc").read_bytes()
    
    # 4. Giải mã bằng Repeating XOR (dùng cycle để không bị cụt flag)
    # Thử với secret_bytes (32 bytes)
    decrypted = bytes([a ^ b for a, b in zip(flag_enc, cycle(secret_bytes))])

    print(decrypted.decode(errors='ignore'))
    
except FileNotFoundError:
    print("Không tìm thấy file flag.enc")