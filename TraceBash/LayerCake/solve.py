# Các byte dữ liệu trích xuất từ phân vùng .data tại unk_4050
unk_4050 = [
    0x08, 0xD3, 0xF8, 0x23, 0x66, 0xC8, 0x11, 0x1B, 
    0x47, 0x4D, 0xFE, 0x3A, 0x5B, 0xC3, 0xCB, 0x9B, 
    0xBC, 0xE0, 0x4E, 0x7F, 0xD0, 0x71, 0x62, 0x4B, 
    0x5C, 0x9C
]

def rotl3(val):
    val &= 0xFF
    return ((val << 3) | (val >> 5)) & 0xFF

def rotr3(val):
    val &= 0xFF
    return ((val >> 3) | (val << 5)) & 0xFF

# Hướng 1: Thực hiện biến đổi tiến (Forward) giống hệt hàm main của chương trình
def forward_transform(data, v5, v6):
    res = bytearray()
    for i, b in enumerate(data):
        val = b ^ v5
        val ^= (7 * i + 11)
        val = rotl3(val)
        val ^= v6
        res.append(val)
    return res

# Hướng 2: Thực hiện biến đổi lùi (Reverse) để giải ngược dữ liệu đầu ra
def reverse_transform(data, v5, v6):
    res = bytearray()
    for i, b in enumerate(data):
        val = b ^ v6
        val = rotr3(val)
        val ^= (7 * i + 11)
        val ^= v5
        res.append(val)
    return res

def is_all_printable(data):
    # Kiểm tra xem toàn bộ 26 byte có phải là ký tự ASCII in được hay không (khoảng trắng từ 32 đến 126)
    return all(32 <= b <= 126 for b in data)

print("[*] Đang tìm kiếm ứng viên flag theo cả 2 hướng...")

# 1. Thử hướng Forward
for v5 in range(100):
    for v6 in range(256):
        cand = forward_transform(unk_4050, v5, v6)
        if is_all_printable(cand):
            try:
                decoded = cand.decode('ascii')
                print(f"[+] Hướng FORWARD | v5={v5:2d}, v6={v6:3d} | Flag: {decoded}")
            except Exception:
                pass

# 2. Thử hướng Reverse
for v5 in range(100):
    for v6 in range(256):
        cand = reverse_transform(unk_4050, v5, v6)
        if is_all_printable(cand):
            try:
                decoded = cand.decode('ascii')
                print(f"[+] Hướng REVERSE | v5={v5:2d}, v6={v6:3d} | Flag: {decoded}")
            except Exception:
                pass

print("[*] Hoàn thành tìm kiếm.")