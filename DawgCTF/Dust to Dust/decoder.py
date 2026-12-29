def decode():
    # Đọc file output.txt và loại bỏ các ký tự xuống dòng (do wrap text)
    with open("output.txt", "r") as f:
        data = f.read().replace('\n', '').replace('\r', '')
    
    # Bỏ ký tự kết thúc file '~'
    if data.endswith('~'):
        data = data[:-1]
        
    # Tách các dòng bằng ký tự delimiter '}'
    rows = data.split('}')
    
    # Loại bỏ phần tử rỗng cuối cùng nếu có
    if rows and rows[-1] == '':
        rows.pop()
        
    original_lines =[]
    
    for row in rows:
        top_line = ""
        bottom_line = ""
        for char in row:
            # Lấy mã ASCII trừ đi 32 để ra số nguyên ban đầu (0-63)
            val = ord(char) - 32
            
            # Chuyển thành nhị phân 6 bit (ví dụ: 5 -> '000101')
            bin_str = bin(val)[2:].zfill(6)
            
            # 3 bit đầu là nửa trên, 3 bit sau là nửa dưới
            top_line += bin_str[0:3]
            bottom_line += bin_str[3:6]
            
        original_lines.append(top_line)
        original_lines.append(bottom_line)
        
    # In ra terminal, dùng '█' cho bit 1 để hiển thị rõ ảnh
    for line in original_lines:
        visual_line = line.replace('1', '█').replace('0', ' ')
        print(visual_line)

if __name__ == "__main__":
    decode()