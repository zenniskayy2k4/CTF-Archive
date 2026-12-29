def solve():
    # Dữ liệu từ file msg.txt
    cipher = [
        212, 222, 52, 234, 44, 156, 96, 149, 122, 84, 164, 111, 148, 46, 218, 43, 
        165, 239, 14, 239, 31, 175, 5, 149, 122, 68, 177, 123, 162, 44, 224, 55, 
        225, 238, 26, 157, 48, 155, 90, 129, 125, 105, 176, 20, 174, 4, 242, 43, 
        228, 215, 26, 232, 48, 155, 112, 171, 98, 87, 197, 21, 176, 31, 133, 84, 
        228, 215, 30, 239, 20, 174, 90, 171, 37, 111, 142, 111, 144, 47, 132, 5, 
        167, 238, 26, 148, 103, 132, 113, 167, 97, 111, 160, 123, 161, 4, 241, 39, 
        225, 239, 32, 251, 33, 132, 113, 187, 98, 108, 160, 119, 161, 46, 218, 93, 
        240, 216, 26, 148, 35, 151, 96, 213, 112, 95, 160, 99, 184, 47, 206, 47, 
        196, 239, 69, 156, 59, 175, 78, 172, 42, 112
    ]

    prefix = "CSCG{"
    
    # Brute force A và B trên 8-bit (0-255)
    for a in range(256):
        for b in range(256):
            # Dựa vào prefix 'CSCG{', ta tìm ra giá trị keystream đầu tiên (s1)
            # s1 = cipher[0] ^ ord('C')
            s1 = cipher[0] ^ ord(prefix[0])
            s2 = cipher[1] ^ ord(prefix[1])
            
            # Kiểm tra xem a, b có thỏa mãn bước nhảy từ s1 sang s2 không
            if (s1 * a + b) % 256 == s2:
                # Nếu khớp, thử tạo ra toàn bộ chuỗi flag
                s = s1
                flag = []
                for val in cipher:
                    char_code = val ^ s
                    # Kiểm tra xem ký tự có in ra được không (ASCII printable)
                    if 32 <= char_code <= 126:
                        flag.append(chr(char_code))
                    else:
                        break
                    # Tính state tiếp theo (chỉ lấy 8 bit thấp)
                    s = (s * a + b) % 256
                
                # Nếu giải mã thành công toàn bộ độ dài cipher
                if len(flag) == len(cipher):
                    res = "".join(flag)
                    if "CSCG{" in res:
                        print(f"[+] Found Flag: {res}")
                        return

if __name__ == "__main__":
    solve()