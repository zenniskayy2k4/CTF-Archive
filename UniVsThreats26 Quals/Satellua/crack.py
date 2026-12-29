import struct

def fold(val):
    """Mô phỏng lại phép XOR 8 byte của hàm FUN_00405800"""
    res = 0
    for i in range(8):
        res ^= (val & 0xFF)
        val >>= 8
    return res

# 15 trạng thái LCG rò rỉ từ lần chạy lỗi của bạn
seq = [0x0e, 0xb2, 0x03, 0xa1, 0x37, 0xba, 0x70, 0x7d, 0x9e, 0x87, 0x08, 0xb0, 0xd2, 0xb6, 0x91]

# Mảng Flag tĩnh mã hóa trong Ghidra
DAT = [0x64, 0x0d, 0xae, 0xf1, 0xbe, 0x1f, 0x6c, 0xf5, 0x38, 0x01, 0xf3, 0xe5, 0x07, 0xe0, 0x98]

print("[*] Đang đọc extracted.luac...")
with open("extracted.luac", "rb") as f:
    data = f.read()

# Trích xuất mù mọi cụm 8-byte có khả năng là hằng số
ints = set()
for i in range(len(data) - 8):
    val = struct.unpack("<Q", data[i:i+8])[0]
    ints.add(val)

print(f"[*] Tìm thấy {len(ints)} số nguyên 64-bit tiềm năng.")
print("[*] Đang phá khóa thuật toán LCG...")

found_A = None
found_C = None

# Giả định hạt giống ban đầu seed_0 = 0. Vậy vòng lặp 1: seed_1 = C
candidate_C = [c for c in ints if fold(c) == seq[0]]

for c in candidate_C:
    for a in ints:
        s = c
        # Tính thử các seed tiếp theo xem có khớp với seq rò rỉ không
        s2 = (s * a + c) & 0xFFFFFFFFFFFFFFFF
        if fold(s2) != seq[1]: continue
        
        s3 = (s2 * a + c) & 0xFFFFFFFFFFFFFFFF
        if fold(s3) != seq[2]: continue
        
        s4 = (s3 * a + c) & 0xFFFFFFFFFFFFFFFF
        if fold(s4) != seq[3]: continue
        
        found_A = a
        found_C = c
        break
    if found_A is not None:
        break

if found_A is not None:
    print(f"[+] THÀNH CÔNG! Đã tìm ra khóa:\n    A = {found_A}\n    C = {found_C}")
    print("[*] Đang tua nhanh máy ảo...")
    
    flag = ""
    seed = 0
    # Lua chạy 15 ký tự
    for i in range(15):
        # Tua nhanh 1.118.344 vòng cho mỗi ký tự
        for _ in range(0x111088):
            seed = (seed * found_A + found_C) & 0xFFFFFFFFFFFFFFFF
        
        bpl = fold(seed)
        flag += chr(DAT[i] ^ bpl)
        
    print(f"\n[+] FLAG CHÍNH THỨC: {flag}")
else:
    print("[-] Không tìm thấy khóa. Cần thuật toán phức tạp hơn.")