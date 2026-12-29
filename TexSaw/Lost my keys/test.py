from PIL import Image

# Mở ảnh đã zoom (hoặc dùng thẳng enhanced_diff.png cũng được)
img = Image.open("enhanced_diff.png")
pixels = img.load()

binary_str = ""
# Duyệt qua hàng đầu tiên (y=0), từ trái sang phải
for x in range(img.width):
    r, g, b = pixels[x, 0][:3] # Lấy giá trị RGB
    if r > 0: # Nếu có màu đỏ (khác biệt)
        binary_str += "1"
    else:
        binary_str += "0"

# Chia chuỗi nhị phân thành các nhóm 8-bit và chuyển sang ký tự
flag = ""
for i in range(0, len(binary_str), 8):
    byte = binary_str[i:i+8]
    if len(byte) == 8:
        char_code = int(byte, 2)
        if char_code == 0: break # Kết thúc chuỗi
        flag += chr(char_code)

print("Flag:", flag)