cipher = bytes.fromhex("77af45fddbd008307ff605c6fb50b9581cfd65f5307be109")
prefix = b"0xV01D{"

def check_flag(pt):
    if pt.startswith(prefix) and pt.endswith(b"}"):
        # Kiểm tra xem có chứa các ký tự rác không thể in được không
        if all(32 <= c <= 126 for c in pt):
            return True
    return False

def solve():
    print("[*] Đang chạy phân tích chuyên sâu (Final Solver)...")
    
    # Chúng ta biết chính xác Flag có 24 byte (do cipher có 24 byte)
    n = len(cipher)
    
    # Vét cạn tất cả các giá trị của 8-byte key 
    # Thay vì brute-force 8 vòng (quá lâu), ta suy ngược Key từ 7 bytes đầu của Prefix
    
    # -------------------------------------------------------------------------
    # KỊCH BẢN 1: Quét 2 chiều (Two hands) - Nửa trái tiến lên, nửa phải lùi về
    # -------------------------------------------------------------------------
    for k7 in range(256):
        # Thiết lập Base Key ban đầu từ 7 byte đã biết + 1 byte đang brute-force
        base_key = bytearray(8)
        for i in range(7):
            base_key[i] = cipher[i] ^ prefix[i] ^ i
        base_key[7] = k7

        # Thử nghiệm 1: Left hand (0->23) XOR key, Right hand (23->0) XOR index
        pt = bytearray(cipher)
        for i in range(n - 1, -1, -1):
            pt[i] ^= i
        for i in range(n):
            pt[i] ^= base_key[i % 8]
        if check_flag(pt): return f"[+] BINGO (Left/Right Hands): {pt.decode()}"

        # Thử nghiệm 2: Đảo thứ tự (Right hand XOR key, Left hand XOR index)
        pt = bytearray(cipher)
        for i in range(n):
            pt[i] ^= base_key[i % 8]
        for i in range(n - 1, -1, -1):
            pt[i] ^= i
        if check_flag(pt): return f"[+] BINGO (Reversed Hands): {pt.decode()}"

    # -------------------------------------------------------------------------
    # KỊCH BẢN 2: "Find what was left behind" -> Phụ thuộc vào byte liền trước (CBC)
    # Ciphertext/Plaintext của block/byte trước làm chìa khóa cho byte sau
    # -------------------------------------------------------------------------
    for left_behind_IV in range(256): # Quét giá trị byte "rớt lại" ban đầu (IV)
        
        # Test 2.1: C[i] = P[i] ^ i ^ Key[i%8] ^ P[i-1]
        for k7 in range(256):
            pt = bytearray(n)
            valid = True
            
            # Tính lại key động cho kịch bản này
            test_key = bytearray(8)
            prev_P = left_behind_IV
            for i in range(7):
                test_key[i] = cipher[i] ^ prefix[i] ^ i ^ prev_P
                prev_P = prefix[i]
            test_key[7] = k7
            
            prev_P = left_behind_IV
            for i in range(n):
                p_byte = cipher[i] ^ i ^ test_key[i % 8] ^ prev_P
                pt[i] = p_byte
                prev_P = p_byte
                
            if check_flag(pt):
                return f"[+] BINGO (Plaintext Chaining CBC): {pt.decode()}"

        # Test 2.2: C[i] = P[i] ^ i ^ Key[i%8] ^ C[i-1]
        for k7 in range(256):
            pt = bytearray(n)
            
            test_key = bytearray(8)
            prev_C = left_behind_IV
            for i in range(7):
                test_key[i] = cipher[i] ^ prefix[i] ^ i ^ prev_C
                prev_C = cipher[i]
            test_key[7] = k7
            
            prev_C = left_behind_IV
            for i in range(n):
                pt[i] = cipher[i] ^ i ^ test_key[i % 8] ^ prev_C
                prev_C = cipher[i]
                
            if check_flag(pt):
                return f"[+] BINGO (Ciphertext Chaining CBC): {pt.decode()}"

    # -------------------------------------------------------------------------
    # KỊCH BẢN 3: Đột biến Key Recursive (Self-mutating array key)
    # Gợi ý: "anything using i % 8" có thể ám chỉ Array xoay vòng
    # -------------------------------------------------------------------------
    for k7 in range(256):
        base_key = bytearray(8)
        for i in range(7): base_key[i] = cipher[i] ^ prefix[i] ^ i
        base_key[7] = k7
        
        # Thử Key mutated by Ciphertext
        pt = bytearray(n)
        k = bytearray(base_key)
        for i in range(n):
            pt[i] = cipher[i] ^ i ^ k[i % 8]
            k[i % 8] ^= cipher[i] # Update rule 1
        if check_flag(pt): return f"[+] BINGO (Key Mutated by C): {pt.decode()}"

        # Thử Key mutated by Plaintext
        pt = bytearray(n)
        k = bytearray(base_key)
        for i in range(n):
            pt[i] = cipher[i] ^ i ^ k[i % 8]
            k[i % 8] ^= pt[i] # Update rule 2
        if check_flag(pt): return f"[+] BINGO (Key Mutated by P): {pt.decode()}"

    return "[-] Bó tay. Vui lòng gửi nội dung file mã hoá gốc (thường là encrypt.py/chall.py) để tôi giải hệ phương trình trực tiếp."

print(solve())