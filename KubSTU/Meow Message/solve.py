def solve_stego(file_path):
    with open(file_path, 'r', encoding='utf-8') as f:
        lines = f.readlines()
    
    binary_str = ""
    for line in lines:
        # Bỏ ký tự xuống dòng (Enter)
        clean_line = line.rstrip('\n\r')
        
        # Xóa hết khoảng trắng/tab ở cuối dòng để tìm ra độ dài thực của phần văn bản/ASCII
        content = clean_line.rstrip(' \t')
        
        # Phần khoảng trắng ẩn chính là phần bị cắt đi ở cuối dòng
        hidden_part = clean_line[len(content):]
        
        for char in hidden_part:
            if char == ' ':
                binary_str += '0'
            elif char == '\t':
                binary_str += '1'
    
    # Chia chuỗi nhị phân thành các nhóm 8-bit và chuyển sang ký tự
    flag = ""
    for i in range(0, len(binary_str), 8):
        byte = binary_str[i:i+8]
        if len(byte) == 8:
            flag += chr(int(byte, 2))
    
    print(f"Flag: {flag}")

solve_stego('message.txt')