import struct
from z3 import *

# 1. Nạp dữ liệu
def read_bin(name):
    with open(name, "rb") as f:
        return f.read()

print("[*] Đang nạp dữ liệu...")
try:
    table1 = read_bin("table1.bin")
    table2 = read_bin("table2.bin")
    matrix_data = read_bin("matrix.bin")
    expected_raw = read_bin("expected.bin")
except FileNotFoundError as e:
    print(f"[-] Lỗi: Thiếu file {e.filename}. Hãy dump lại 4 file từ GDB.")
    exit()

# Chuyển 110 bytes expected thành 55 số 16-bit (Little Endian)
# Ví dụ: [0x62, 0xe8] -> 0xe862
expected_u16 = struct.unpack("<55H", expected_raw)

# 2. Thiết lập Z3
s = Solver()
# Flag gồm 55 biến, mỗi biến là 8-bit (ASCII)
flag = [BitVec(f'f_{i}', 8) for i in range(55)]

# Ràng buộc: Flag phải là ký tự in được (ASCII 32-126)
for c in flag:
    s.add(c >= 32, c <= 126)

# 3. Xây dựng hệ phương trình 16-bit
print("[*] Đang thiết lập hệ phương trình 16-bit...")
for i in range(55):
    # Công thức: Sum ( (t1[i]*t2[j]*1337 + mtx[i*55+j]) * flag[j] ) mod 65536
    # Chúng ta dùng ZeroExtend để đưa flag (8-bit) lên 16-bit trước khi nhân
    equation = 0
    for j in range(55):
        weight = (table1[i] * table2[j] * 1337 + matrix_data[i*55 + j]) & 0xFFFF
        # Nhân trọng số 16-bit với ký tự flag 8-bit
        equation += weight * ZeroExt(8, flag[j])
    
    # Kết quả cuối cùng (16-bit) phải khớp với expected_u16[i]
    s.add((equation & 0xFFFF) == expected_u16[i])

# 4. Giải quyết
print("[*] Đang giải (Z3 sẽ xử lý nhanh vì biến chỉ là 8-bit)...")
if s.check() == sat:
    m = s.model()
    res = "".join([chr(m[flag[i]].as_long()) for i in range(55)])
    print("\n" + "="*40)
    print(f"[+] FLAG THẬT SỰ: CTF{{th1s{res}}}")
    print(f"[+] SUBMIT: dach2026{{CTF{{th1s{res}}}}}")
    print("="*40)
else:
    print("[-] Không tìm thấy nghiệm.")
    print("[!] Gợi ý: Kiểm tra lại xem file expected.bin có đúng 110 bytes không.")