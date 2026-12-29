import string

# Bảng mã chuẩn của đề
alphabet = string.ascii_uppercase + string.ascii_lowercase + string.digits
char_map = {ch: i for i, ch in enumerate(alphabet)}
num_map = {i: ch for i, ch in enumerate(alphabet)}

def solve_flag(file_path):
    extracted = []
    
    print("[*] Đang đọc file và lọc CHÍNH XÁC các ký tự thuộc bảng mã...")
    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
        i = 0
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            for char in chunk:
                # Sửa lỗi: Chỉ lấy đúng các ký tự tiếng Anh/Số và dấu ngoặc, phớt lờ hoàn toàn ký tự Cyrillic
                if char in char_map or char in '()_{}':
                    extracted.append((i, char))
                i += 1

    print(f"[*] Lọc xong. Tìm thấy {len(extracted)} ký tự hợp lệ.")

    # Hàm giải mã đầy đủ chuỗi ký tự được trích xuất
    def decrypt_full(extracted_chars, A, B, C):
        result = ""
        for orig_i, E_char in extracted_chars:
            if E_char in '()_{}':
                result += E_char
            elif E_char in char_map:
                e_val = char_map[E_char]
                rem = orig_i % 3
                
                # Giải ngược modulo
                if rem == 0:
                    p_val = ((e_val - A) * 43) % 62
                elif rem == 1:
                    p_val = ((e_val - B - 11) * 11) % 62
                else:
                    p_val = ((e_val - C - 23) * 49) % 62
                    
                result += num_map[p_val]
        return result

    print("[*] Đang dùng Sliding Window để tìm chữ 'KubSTU' và phá khóa...")
    known_pt = "KubSTU"
    
    # Trượt qua từng vị trí j trong chuỗi 54 ký tự
    for j in range(len(extracted) - len(known_pt) + 1):
        A, B, C = None, None, None
        valid = True
        
        for k in range(len(known_pt)):
            idx, E_char = extracted[j + k]
            P_char = known_pt[k]
            
            if E_char not in char_map:
                valid = False
                break
                
            p_val = char_map[P_char]
            e_val = char_map[E_char]
            rem = idx % 3
            
            # Khôi phục các biến cộng (A, B, C) từ phương trình gốc
            if rem == 0:
                curr_A = (e_val - p_val * 13) % 62
                if A is not None and A != curr_A: valid = False
                A = curr_A
            elif rem == 1:
                curr_B = (e_val - p_val * 17 - 11) % 62
                if B is not None and B != curr_B: valid = False
                B = curr_B
            else:
                curr_C = (e_val - p_val * 19 - 23) % 62
                if C is not None and C != curr_C: valid = False
                C = curr_C
                
        # Nếu 6 ký tự liên tiếp đều khớp với cùng 1 bộ hằng số A, B, C => Bingo!
        if valid and A is not None and B is not None and C is not None:
            print(f"[+] Phá khóa thành công! Các hệ số giải mã tìm được: A={A}, B={B}, C={C}")
            decrypted_flag = decrypt_full(extracted, A, B, C)
            print(f"[+] Flag hoàn chỉnh của bạn:\n\n{decrypted_flag}\n")
            return

    print("[-] Vẫn không tìm thấy. Dưới đây là chuỗi mã hóa thuần để bạn kiểm tra trực tiếp:")
    print("".join(c for _, c in extracted))

if __name__ == "__main__":
    solve_flag("Weird_Furry_text.txt")