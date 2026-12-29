from PIL import Image
import os

files = sorted([f for f in os.listdir('.') if f.startswith('img_') and f.endswith('.png')])
bits = ""

# Thử với một tọa độ nghi vấn (ví dụ tâm ảnh)
target_x, target_y = 400, 300 

for f in files:
    img = Image.open(f).convert('RGB')
    r, g, b = img.getpixel((target_x, target_y))
    # Lấy bit cuối cùng của màu Đỏ
    bits += str(r & 1)

# Chuyển chuỗi bit thành Flag
flag = ""
for i in range(0, len(bits), 8):
    byte = bits[i:i+8]
    flag += chr(int(byte, 2))

print("Kết quả quét toàn bộ bit:", flag)