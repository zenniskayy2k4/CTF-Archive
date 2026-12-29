import numpy as np
from PIL import Image

# Đọc dữ liệu từ file đã XOR (recovered_file)
with open('recovered_file', 'rb') as f:
    data = f.read()

# Bỏ qua header cũ (thử cắt 15-17 byte đầu)
pixel_data = np.frombuffer(data[15:], dtype=np.uint8)

# 1. Đảo ngược màu (Trắng -> Đen, Đen -> Trắng)
# Vì mã vạch chuẩn cần vạch đen trên nền trắng
pixel_data = 255 - pixel_data

# 2. Định dạng lại ảnh với Width = 184
width = 184
height = len(pixel_data) // (width * 3)
img_array = pixel_data[:width * height * 3].reshape((height, width, 3))

# 3. Chốt hạ: Chỉnh kích thước cho giống mã vạch thật
img = Image.fromarray(img_array)
# Chúng ta bóp chiều cao lại (ví dụ về 100 pixel) và kéo rộng ra để dễ quét
final_barcode = img.resize((600, 150), Image.NEAREST)
final_barcode.save('barcode_final.png')

print("Đã tạo file 'barcode_final.png'. Hãy quét nó bằng trình quét PDF417!")