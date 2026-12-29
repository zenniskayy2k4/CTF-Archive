# Đọc nội dung file
with open('ancient_note.txt', 'r', encoding='utf-8') as f:
    text = f.read()

# Lọc ra chỉ lấy các ký tự ZWSP (\u200b) và ZWNJ (\u200c)
zw_chars = [c for c in text if c in ['\u200b', '\u200c']]

# Trường hợp 1: ZWSP = '0', ZWNJ = '1'
binary = "".join(['0' if c == '\u200b' else '1' for c in zw_chars])

def decode_binary_to_ascii(bin_str):
    # Cắt chuỗi nhị phân thành từng block 8 bit và chuyển sang ký tự
    chars = []
    for i in range(0, len(bin_str), 8):
        byte = bin_str[i:i+8]
        if len(byte) == 8:
            chars.append(chr(int(byte, 2)))
    return "".join(chars)

print("[-] Đang trích xuất dữ liệu...")
print(f"Tổng số ký tự ẩn tìm thấy: {len(zw_chars)}\n")

print(decode_binary_to_ascii(binary))