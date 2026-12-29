with open('passwords.txt', 'rb') as f:
    data = f.read()
    
    bits = ""
    for byte in data:
        # Lấy bit cuối cùng (byte % 2)
        bits += str(byte % 2)
    
    # Chuyển chuỗi bit thành bytes
    def bits_to_bytes(bit_str):
        byte_list = []
        for i in range(0, len(bit_str), 8):
            byte = bit_str[i:i+8]
            if len(byte) == 8:
                byte_list.append(int(byte, 2))
        return bytes(byte_list)

    result = bits_to_bytes(bits)
    # Kiểm tra xem có chứa flag không
    if b"upCTF" in result:
        print("Đã tìm thấy flag trong LSB!")
        print(result[result.find(b"upCTF"):result.find(b"}", result.find(b"upCTF"))+1])