from pwn import *
import re

# Tắt log hệ thống của pwntools để tiết kiệm mili-giây
context.log_level = 'error'

# Bộ từ điển siêu chuẩn đã cập nhật tất cả các ký tự bị làm nhiễu từ log của bạn
DIGITS = {
    0x7b6f: "0", 0x7557: "0", 0x7b5f: "0", 
    0x1249: "1", 0x2492: "1", 0x4924: "1",
    0x73e7: "2", 0x7397: "2", 
    0x73cf: "3", 0x7317: "3", 
    0x5bc9: "4", 0x5b91: "4", 
    0x79cf: "5", 0x7c17: "5", 
    0x79ef: "6", 0x7c9f: "6", 
    0x7249: "7", 
    0x7bef: "8", 0x7bdf: "8", 
    0x7bcf: "9", 0x7d17: "9"
}

def parse_ocr(block_text):
    """Quét ảnh ASCII sang số tốc độ cao"""
    lines =[l.rstrip() for l in block_text.splitlines() if l.strip()]
    if len(lines) < 5: return 0
    
    width = max(len(l) for l in lines)
    num_digits = (width + 2) // 5
    res = ""
    foreground = "@%#*" 

    for d in range(num_digits):
        bitmask = 0
        for r in range(5):
            for c in range(3):
                col = d * 5 + c
                if col < len(lines[r]) and lines[r][col] in foreground:
                    bitmask |= (1 << (14 - (r * 3 + c)))
        
        # Nếu có số lạ thì trả về 0 để không bị crash
        digit = DIGITS.get(bitmask, "0")
        res += digit
    return int(res) if res else 0

def solve_sequence(s0, s1, C, D, E, N):
    """Phát hiện chu kỳ cực nhanh (Cycle Detection)"""
    if N == 0: return s0
    if N == 1: return s1

    memo = {}
    curr_s_prev2 = s0
    curr_s_prev1 = s1
    
    for i in range(2, N + 1):
        state = (curr_s_prev1, curr_s_prev2)
        if state in memo:
            start_i = memo[state]
            period = i - start_i
            remaining = (N - i) % period
            for _ in range(remaining + 1):
                new_s = ((curr_s_prev1 * C) ^ (curr_s_prev2 + D)) % E
                curr_s_prev2, curr_s_prev1 = curr_s_prev1, new_s
            return curr_s_prev1
        
        memo[state] = i
        new_s = ((curr_s_prev1 * C) ^ (curr_s_prev2 + D)) % E
        curr_s_prev2, curr_s_prev1 = curr_s_prev1, new_s
        
    return curr_s_prev1

def main():
    print("[*] Đang kết nối và tiến hành giải (thời gian tính toán < 0.1s)...")
    try:
        io = remote('34.131.216.230', 1337)

        # --- TASK 1 ---
        io.recvuntil(b"Calculate: ")
        math_expr = io.recvline().decode().strip()
        ans1 = eval(math_expr)
        
        # Dùng sendlineafter để "ăn" triệt để dấu "> " dư thừa của Task 1
        io.sendlineafter(b"> ", str(ans1).encode())

        # --- TASK 2 ---
        # Đọc dữ liệu đến sát câu hỏi cuối cùng
        raw_data = io.recvuntil(b"Find the value of S_").decode()
        
        # Đọc động số N (Ví dụ: 50000000)
        target_n = int(io.recvline().decode().strip())
        
        # Regex tìm S0 và S1
        s0 = int(re.search(r"S_0 = (\d+)", raw_data).group(1))
        s1 = int(re.search(r"S_1 = (\d+)", raw_data).group(1))
        
        def get_section(name):
            try:
                parts = raw_data.split(f"--- VALUE OF {name} ---")[1]
                lines =[l for l in parts.splitlines() if l.strip()][:5]
                return "\n".join(lines)
            except: return ""

        # Bóc tách và Convert OCR
        val_C = parse_ocr(get_section("C"))
        val_D = parse_ocr(get_section("D"))
        val_E = parse_ocr(get_section("E"))
        
        if val_E == 0:
            print("[!] E = 0. Có lỗi khi nhận diện OCR.")
            return

        # Tính toán kết quả cực nhanh
        ans2 = solve_sequence(s0, s1, val_C, val_D, val_E, target_n)
        
        # Gửi trả Task 2 (đợi dấu "> " của Task 2 xuất hiện rồi mới gửi)
        io.sendlineafter(b"> ", str(ans2).encode())

        # --- LẤY FLAG ---
        print("[+] Đã qua 2 ải! Đang chờ Flag từ server...")
        
        # Nhận tất cả dữ liệu server trả về cho đến khi server đóng kết nối
        flag = io.recvall(timeout=2).decode(errors='ignore')
        print("\n=== KẾT QUẢ TỪ SERVER ===")
        print(flag)

    except Exception as e:
        print(f"\n[!] Có lỗi xảy ra: {e}")

if __name__ == "__main__":
    main()