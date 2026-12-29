with open('spongebob.jpeg', 'rb') as f:
    data = bytearray(f.read())

# Sửa Header JPEG (FF D8)
data[0] = 0xFF
data[1] = 0xD8

# Sửa phần định danh "Exif" (Thay 88 89 bằng 69 66)
# Offset 8 và 9 trong file của bạn đang là 88 89
data[8] = 0x69 # 'i'
data[9] = 0x66 # 'f'

with open('spongebob_fixed.jpg', 'wb') as f:
    f.write(data)

print("Đã tạo file spongebob_fixed.jpg chuẩn định dạng JPEG!")