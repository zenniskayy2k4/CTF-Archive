# Thông số từ đề bài
a = 1664525
c = 1013904223
m = 4294967296

def solve():
    # BƯỚC 1: Điền output bạn lấy được từ API vào đây
    # Ví dụ: curl "...?action=next&position=0"
    out0 = 54967
    out1 = 26646

    current_state = None

    # BƯỚC 2: Brute-force 16 bit thấp (chỉ 65536 trường hợp, rất nhanh)
    print("[*] Đang tìm trạng thái nội bộ...")
    for k in range(65536):
        s0_guess = (out0 << 16) | k
        s1_guess = (a * s0_guess + c) % m
        
        if (s1_guess >> 16) == out1:
            print(f"[+] Tìm thấy trạng thái tại pos 1: {s1_guess}")
            current_state = s1_guess
            break
    
    if current_state is None:
        print("[-] Không tìm thấy state phù hợp. Hãy kiểm tra lại output.")
        return

    # BƯỚC 3: Tiến tới position 100
    # Hiện tại đang ở pos 1, cần chạy 99 bước nữa
    for i in range(1, 100):
        current_state = (a * current_state + c) % m
    
    prediction = current_state >> 16
    print(f"[!] Dự đoán tại position 100: {prediction}")
    print(f"Dán giá trị này vào action=certify&prediction={prediction}")

solve()