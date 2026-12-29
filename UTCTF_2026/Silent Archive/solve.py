def decode_whitespace_to_text(filename):
    with open(filename, 'rb') as f:
        content = f.read()

    # Bước 1: Trích xuất bit (Space = 0, Tab = 1)
    # Lưu ý: Một số bài có thể ngược lại (Space=1, Tab=0), 
    # bạn có thể đổi chỗ nếu kết quả ra rác.
    bits = ""
    for byte in content:
        if byte == 32:   # Mã ASCII của Space
            bits += "0"
        elif byte == 9:  # Mã ASCII của Tab
            bits += "1"

    # Bước 2: Gom 8 bit thành 1 ký tự ASCII
    decoded_text = ""
    for i in range(0, len(bits), 8):
        byte_chunk = bits[i:i+8]
        if len(byte_chunk) == 8:
            # Chuyển từ hệ nhị phân sang số nguyên, rồi sang ký tự
            decoded_text += chr(int(byte_chunk, 2))
    
    return decoded_text

# Chạy thử
try:
    result = decode_whitespace_to_text('NotaFlag.txt')
    print(result)
except Exception as e:
    print(f"Lỗi: {e}")