from PIL import Image
import os

# Lấy danh sách file ảnh và sắp xếp theo đúng thứ tự tên
files = sorted([f for f in os.listdir('.') if f.startswith('img_') and f.endswith('.png')])

bits = ""
for filename in files:
    img = Image.open(filename).convert('1') # Chuyển về đen trắng (1-bit)
    pixel = img.getpixel((0, 0)) # Lấy giá trị pixel tại góc (0,0)
    
    # Thường pixel trắng (255) là bit 1, đen (0) là bit 0
    bits += "1" if pixel > 0 else "0"

with open("output.bin", "wb") as f:
    for i in range(0, len(bits), 8):
        byte = bits[i:i+8]
        f.write(int(byte, 2).to_bytes(1, byteorder='big'))