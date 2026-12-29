# 1. Chuỗi nhị phân lấy từ trường Subject trong Metadata (exiftool)
binary_data = "00100101001001100010011000111111001111110001011100011101000000110000110000010010001101000001001000011000000001110011000000001100000010110000001000000000000101100000001000011101000010110011011000000111000010100000110100110100010100100100000001001100010111010101111001011100010110110101011001011000010110000100011000010001"

# 2. Key giải được từ đàn chim
key = "lookslikeakeytome"

flag = ""
# Cắt chuỗi nhị phân thành từng cụm 8-bit (1 byte)
for i in range(0, len(binary_data), 8):
    byte_str = binary_data[i:i+8]
    if len(byte_str) < 8: break # Bỏ qua nếu mẩu cuối không đủ 8 bit
    
    char_code = int(byte_str, 2) # Chuyển nhị phân sang số thập phân
    
    # Lấy ký tự tương ứng của key (xoay vòng key bằng phép chia lấy dư %)
    key_char = key[(i // 8) % len(key)]
    
    # Thực hiện phép toán XOR và chuyển về ký tự ASCII
    flag += chr(char_code ^ ord(key_char))

print(f"Flag: {flag}")