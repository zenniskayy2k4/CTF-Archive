from z3 import *
import sys

# Dữ liệu nguyên bản
ct_nums = [95, 181, 145, 39, 245, 91, 212, 232, 123, 220, 167, 69, 91, 208, 
           245, 164, 245, 145, 123, 94, 62, 150, 94, 172, 83, 135, 96, 153, 
           2, 208, 96, 172, 201, 5, 19]

flag_nums = [131, 91, 90, 53, 95, 218, 238, 211, 91, 4, 
             201, 182, 135, 245, 167, 74, 90, 145, 96, 238]

kpa_text = "May the Force be with you, young padawan. CIT"

def solve_lcg(bits, shift, op='XOR'):
    s = Solver()
    
    # Ẩn số của phương trình LCG: a (Multiplier) và c (Increment)
    a = BitVec('a', bits)
    c = BitVec('c', bits)
    
    # Tổng số nhịp sinh của LCG (Bao gồm chuỗi KPA + dấu ngoặc '{' + nội dung Flag)
    total_steps = len(kpa_text) + 1 + len(flag_nums) 
    states = [BitVec(f'state_{i}', bits) for i in range(total_steps)]
    
    # 1. Ràng buộc toán học: State cập nhật liên tục X_n+1 = (a * X_n + c)
    for i in range(total_steps - 1):
        s.add(states[i+1] == a * states[i] + c)
        
    # 2. Nạp 35 bytes Known Plaintext vào hệ phương trình
    num_idx = 0
    for i, char in enumerate(kpa_text):
        if char.isalpha(): # Chỉ có chữ cái mới có output số liệu
            # Trích xuất byte Keystream từ State 
            k_byte = Extract(shift + 7, shift, states[i])
            
            # Cấu trúc mã hóa: C = P ^ K hoặc C = P + K
            if op == 'XOR':
                known_k = ord(char) ^ ct_nums[num_idx]
            else: # Phép Cộng
                known_k = (ct_nums[num_idx] - ord(char)) % 256
                
            # Ép phương trình phải khớp với Keystream thực tế
            s.add(k_byte == known_k)
            num_idx += 1
            
    # 3. Kích hoạt Z3 Solver!
    if s.check() == sat:
        m = s.model()
        print(f"\n[+] BINGO! Đã Crack thành công State của LCG ({bits}-bit, {op}).")
        print(f"    [*] Multiplier (a) : {hex(m[a].as_long())}")
        print(f"    [*] Increment (c)  : {hex(m[c].as_long())}")
        
        # 4. Roll forward State để Phục hồi Flag
        flag_start_idx = len(kpa_text) + 1 # Bỏ qua phần text và ký tự '{'
        flag = ""
        
        for i in range(len(flag_nums)):
            state_val = m[states[flag_start_idx + i]].as_long()
            k = (state_val >> shift) & 0xFF
            
            if op == 'XOR':
                flag_char = chr(flag_nums[i] ^ k)
            else:
                flag_char = chr((flag_nums[i] - k) % 256)
                
            flag += flag_char
            
        print(f"\n[+] FLAG HOÀN CHỈNH: CIT{{{flag}}}")
        return True
    return False

print("[*] Đang khởi chạy Hệ phương trình đại số Z3...")
print("[*] Bắt đầu rải thảm các cấu hình LCG CTF phổ biến. Vui lòng đợi...\n")

# LCG CTF thường dùng 32-bit hoặc 64-bit. Keystream lấy ở bit thấp (0) hoặc bit cao (24/16)
configs = [
    (32, 0), (32, 24), (32, 16), 
    (64, 0), (64, 56)
]

# Thử nghiệm cả 2 kịch bản mã hóa: Dùng XOR truyền thống hoặc Phép Cộng (ADD)
for op in ['XOR', 'ADD']:
    for bits, shift in configs:
        if solve_lcg(bits, shift, op):
            sys.exit(0)

print("\n[-] Z3 Solver báo UNSAT (Vô nghiệm) cho các cấu hình cơ bản.")
print("[-] Khả năng đề dùng hàm XORShift hoặc một bộ biến đổi state phức tạp hơn cấu trúc tuyến tính.")