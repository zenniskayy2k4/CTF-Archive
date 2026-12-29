# Hàm này mô phỏng phép biến đổi trong encrypt
def transform_key_char(k_val):
    return ((k_val * 8) + 0x13) % 0x3d + 0x41

def solve_reverse_challenge(actual_secret_bytes):
    # Bước 1: Xây dựng bảng tra cứu (mapping từ S_value về K_value)
    # K_value là ký tự đầu vào (0-255), S_value là ký tự secret (84-104)
    s_to_k_map = {}
    for k_candidate in range(256): # K có thể là bất kỳ byte nào từ 0 đến 255
        s_val_calculated = transform_key_char(k_candidate)
        # Nếu có nhiều K dẫn đến cùng một S, chúng ta chỉ cần một cái
        if s_val_calculated not in s_to_k_map:
            s_to_k_map[s_val_calculated] = k_candidate
        # else:
            # print(f"Warning: Both {k_candidate} and {s_to_k_map[s_val_calculated]} map to {s_val_calculated}")

    # Bước 2: Dùng bảng tra cứu để giải mã chuỗi secret
    decrypted_key_bytes = []
    for s_byte in actual_secret_bytes:
        if s_byte not in s_to_k_map:
            print(f"Error: Secret byte {s_byte} (char '{chr(s_byte)}') does not have a corresponding key character in our map.")
            print("This usually means the 'actual_secret_bytes' is incorrect or the math is off.")
            return None
        decrypted_key_bytes.append(s_to_k_map[s_byte])
            
    # Chuyển đổi list byte thành chuỗi
    # Dùng 'latin-1' encoding vì các byte có thể không phải là ký tự ASCII in được
    final_key = bytes(decrypted_key_bytes).decode('latin-1') 
    
    return final_key

# ====================================================================
# BƯỚC QUAN TRỌNG NHẤT: BẠN PHẢI TÌM CHUỖI 'secret' THỰC TẾ TỪ BINARY CỦA BẠN.
# Ví dụ: Giả sử sau khi phân tích binary, bạn tìm thấy chuỗi `secret` là:
# b"TdY`aVeb`cVdYhZf"
# Chuỗi này dài 15 bytes. (phù hợp với fgets đọc tối đa 29 bytes)
# Và tất cả các ký tự của nó (T=84, d=100, Y=89, `=96, a=97, V=86, e=101, b=98, `=96, c=99, V=86, d=100, Y=89, h=104, Z=90, f=102)
# đều nằm trong khoảng [84, 104] như chúng ta đã phân tích.
# Đây là một ví dụ phổ biến cho chuỗi secret trong các bài CTF như thế này.
# BẠN HÃY THAY THẾ CHUỖI NÀY BẰNG CHUỖI BẠN TÌM ĐƯỢC TỪ BINARY CỦA MÌNH!
# ====================================================================

# Thay thế bằng chuỗi secret thực tế của bạn
# Ví dụ giả định:
# actual_secret_from_binary = b"YOUR_ACTUAL_SECRET_STRING_HERE"
# Một chuỗi ví dụ phổ biến trong các CTF phù hợp với điều kiện:
actual_secret_from_binary = b"TdY`aVeb`cVdYhZf" # Đây là ví dụ, hãy tìm chuỗi của riêng bạn!

if __name__ == "__main__":
    key = solve_reverse_challenge(actual_secret_from_binary)
    if key:
        print(f"Key cần thiết để chạy binary: {key}")
        print("Hãy chạy chương trình và nhập key này vào.")
    else:
        print("Không thể tạo key. Vui lòng kiểm tra lại chuỗi 'secret' và phân tích của bạn.")