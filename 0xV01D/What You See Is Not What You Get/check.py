# Đọc file chứa payload
with open("challenge.txt", "r", encoding="utf-8") as f:
    text = f.read()

# Lọc chỉ lấy các ký tự tàng hình phổ biến
zw_data = "".join(c for c in text if c in ['\u200B', '\u200C', '\u200D'])

# Ánh xạ: u200B -> 0, u200C -> 1, u200D -> khoảng trắng tách byte
binary_blocks = zw_data.replace('\u200B', '0').replace('\u200C', '1').split('\u200D')

decoded_text = ""
for block in binary_blocks:
    if block: # Bỏ qua các block rỗng
        try:
            # Ép kiểu nhị phân sang ASCII
            decoded_text += chr(int(block, 2))
        except ValueError:
            pass

print("Chuỗi raw sau khi bóc tách:")
print(decoded_text)