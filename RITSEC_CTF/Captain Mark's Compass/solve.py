import math
import string

def solve():
    # 1. ĐỌC DỮ LIỆU TỪ LOGBOOK
    try:
        with open("logbook.txt", "r") as f:
            content = f.read()
            log_str = content.split("Log: [")[1].split("]")[0]
            log = [int(x.strip()) for x in log_str.split(",")]
            ct_hex = content.split("Ciphertext: ")[1].strip()
            ciphertext = bytes.fromhex(ct_hex)
    except Exception as e:
        print(f"[-] Lỗi đọc file: {e}")
        return

    print(f"[*] Đã tải {len(log)} số. Đang tìm số nguyên tố P từ hư vô...")

    # 2. TÌM P BẰNG THUẬT TOÁN ROBUST GCD
    # G_n = |D_{n+1}^2 - D_n * D_{n+2}| phải chia hết cho P
    diffs = [log[i+1] - log[i] for i in range(len(log)-1)]
    g_vals = []
    for i in range(len(diffs)-2):
        val = abs(diffs[i+1]**2 - diffs[i]*diffs[i+2])
        if val > 0:
            g_vals.append(val)

    # Thay vì GCD tất cả, tìm GCD của các cặp. 
    # Giá trị xuất hiện nhiều nhất và lớn nhất chính là P.
    possible_Ps = []
    for i in range(len(g_vals)-1):
        cand = math.gcd(g_vals[i], g_vals[i+1])
        if cand > 2**250: # P trong bài này thường rất lớn (256-1024 bits)
            possible_Ps.append(cand)
    
    if not possible_Ps:
        print("[-] Không tìm thấy P. Có thể Captain đổi mood quá nhanh?")
        return

    # Lấy giá trị phổ biến nhất trong danh sách các GCD tìm được
    P = max(set(possible_Ps), key=possible_Ps.count)
    
    # Loại bỏ các thừa số nhỏ (nếu P bị dính thêm rác khi GCD)
    for small_prime in [2, 3, 5, 7, 11, 13]:
        while P % small_prime == 0:
            P //= small_prime
            
    print(f"[+] Đã tìm thấy P: {P}")

    # 3. KHÔI PHỤC CÁC TRẠNG THÁI (a, b)
    moods = set()
    for i in range(len(log) - 3):
        s1, s2, s3, s4 = log[i], log[i+1], log[i+2], log[i+3]
        try:
            # Giải hệ LCG
            inv = pow(s2 - s1, -1, P)
            a = ((s3 - s2) * inv) % P
            b = (s2 - a * s1) % P
            # Kiểm tra xem bộ (a, b) này có ổn định không
            if (a * s3 + b) % P == s4:
                moods.add((a, b))
        except: continue
    
    mood_list = list(moods)
    print(f"[*] Khôi phục được {len(mood_list)} bộ tham số (a, b).")

    # 4. GIẢI MÃ BẰNG BEAM SEARCH (ƯU TIÊN NGÔN NGỮ)
    print("[*] Đang dò tìm đường đến kho báu...")
    
    # Queue: (điểm_ưu_tiên, s_hiện_tại, flag_đã_giải)
    queue = [(0, log[-1], "")]
    
    def get_score(char):
        if char in string.ascii_lowercase: return 10
        if char == "_": return 15
        if char in string.ascii_uppercase: return 7
        if char in string.digits: return 5
        if char in "{}": return 10
        return -20

    for i in range(len(ciphertext)):
        new_queue = []
        target = ciphertext[i]
        
        for score, curr_s, curr_f in queue:
            for a, b in mood_list:
                next_s = (a * curr_s + b) % P
                char = chr((next_s & 0xFF) ^ target)
                
                if 32 <= ord(char) <= 126:
                    # Kiểm tra định dạng RS{
                    if i == 0 and char != 'R': continue
                    if i == 1 and char != 'S': continue
                    if i == 2 and char != '{': continue
                    # Chặn đóng ngoặc sớm
                    if i < len(ciphertext)-1 and char == '}': continue
                    if i == len(ciphertext)-1 and char != '}': continue
                    
                    new_queue.append((score + get_score(char), next_s, curr_f + char))
        
        # Lọc lấy 500 nhánh tốt nhất
        new_queue.sort(key=lambda x: x[0], reverse=True)
        queue = new_queue[:500]

    # 5. XUẤT KẾT QUẢ
    print("\n" + "="*50)
    for _, _, flag in queue:
        if "_" in flag: # Flag thật thường có gạch dưới
            print(f"FLAG: {flag}")
            break
    print("="*50)

if __name__ == "__main__":
    solve()