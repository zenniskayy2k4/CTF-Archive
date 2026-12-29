def solve():
    # Hằng số từ code Java
    l1 = 2194307438957234483
    l2 = 148527584754938272
    target = "145511939249997195145441944550467175145531942549987228145401943650017203145451934650207244145651934650127169"

    # Tính toán 4 khóa (c2 ^ c3) dựa trên logic Java: 
    # (char)(int)(l1 >>> b % 4 * 16 & 0xFFFFL)
    keys = []
    for b in range(4):
        c2 = (l1 >> (b * 16)) & 0xFFFF
        c3 = (l2 >> (b * 16)) & 0xFFFF
        keys.append(c2 ^ c3)

    flag = ""
    current_pos = 0
    b_idx = 0
    
    # Duyệt qua chuỗi mục tiêu
    while current_pos < len(target):
        found = False
        # Thử từng ký tự ASCII có thể có trong Flag (từ dấu cách đến dấu })
        for char_code in range(32, 127):
            xor_result = char_code ^ keys[b_idx % 4]
            str_result = str(xor_result)
            
            # Kiểm tra xem kết quả XOR có khớp với đoạn tiếp theo trong chuỗi target không
            if target.startswith(str_result, current_pos):
                flag += chr(char_code)
                current_pos += len(str_result)
                b_idx += 1
                found = True
                break
        
        if not found:
            print(f"Không tìm thấy ký tự tại vị trí {current_pos}")
            break

    print("Flag:", flag)

solve()