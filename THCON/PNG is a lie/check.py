def solve():
    with open('weird_file.thc', 'rb') as f:
        data = f.read()

    bits = ""
    # Duyệt qua từng byte để tìm emoji (mỗi emoji này dài 4 byte trong UTF-8)
    i = 0
    while i < len(data):
        # Kiểm tra byte bắt đầu của emoji UTF-8 (f0 9f 91)
        if data[i:i+3] == b'\xf0\x9f\x91':
            emoji_byte = data[i+3]
            if emoji_byte == 0x8d: # 👍
                bits += "1"
            elif emoji_byte == 0x8e: # 👎
                bits += "0"
            i += 4
        else:
            # Nếu là ký tự nhiễu (ASCII), bỏ qua và sang byte tiếp theo
            i += 1

    # Chuyển chuỗi bit thành byte
    byte_arr = bytearray()
    for i in range(0, len(bits), 8):
        byte_str = bits[i:i+8]
        if len(byte_str) == 8:
            byte_arr.append(int(byte_str, 2))

    # Ghi ra file PNG
    with open('result.png', 'wb') as f:
        f.write(byte_arr)
    
    print("Xong! Kiểm tra file result.png nhé.")

solve()