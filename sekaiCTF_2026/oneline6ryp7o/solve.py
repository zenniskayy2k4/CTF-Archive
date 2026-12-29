from z3 import *

solver = Solver()

prefix = b"SEKAI{"
suffix = b"}"

# 1. Dùng BitVec 8-bit thay vì Int. Z3 sẽ giải quyết ở cấp độ bit rất nhanh.
chars = [BitVec(f'c_{i}', 8) for i in range(67)]
for c in chars:
    solver.add(Or(c == 54, c == 55)) # 54 là '6', 55 là '7'

# 2. Chuyển đổi prefix và suffix thành các BitVec 8-bit
flag_bytes = [BitVecVal(b, 8) for b in prefix] + chars + [BitVecVal(b, 8) for b in suffix]

# 3. Nối tất cả lại thành một vector bit khổng lồ dài 592 bit (74 bytes * 8)
flag_bv = Concat(flag_bytes)

# 4. Số chia cũng phải được định nghĩa là một BitVec 592-bit để khớp kiểu dữ liệu
modulus = BitVecVal(2**67 - 1, 592)

# 5. Dùng phép chia lấy dư không dấu (Unsigned Remainder) của Z3
solver.add(URem(flag_bv, modulus) == 0)

print("Đang chạy Z3 Solver...")
if solver.check() == sat:
    model = solver.model()
    inner_flag = "".join(chr(model[c].as_long()) for c in chars)
    print(f"\n[+] TÌM THẤY FLAG:\nSEKAI{{{inner_flag}}}")
else:
    print("[-] Không tìm thấy flag!")