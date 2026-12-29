import numpy as np
from PIL import Image

# 1. Đọc ảnh đã bị biến dạng (1888x1888 grayscale)
img = Image.open('chall.png')
arr = np.array(img)

# 2. Làm phẳng ảnh thành mảng 1 chiều chứa các bytes (pixel)
flat_arr = arr.flatten()

# 3. Thông số ảnh gốc (lấy từ Exiftool Comment và tên bài triplets)
width = 2000
height = 594
channels = 3 # RGB = triplets

# Tính tổng số bytes cần thiết cho ảnh gốc
target_bytes = width * height * channels

# 4. Cắt mảng lấy đúng số lượng bytes của ảnh gốc (loại bỏ padding)
raw_bytes = flat_arr[:target_bytes]

# 5. Reshape mảng về lại thành dạng ảnh 3D (Height, Width, Channels)
reconstructed_arr = raw_bytes.reshape((height, width, channels))

# 6. Tạo ảnh mới từ mảng numpy và lưu lại
out_img = Image.fromarray(reconstructed_arr.astype('uint8'), 'RGB')
out_img.save('flag.png')
out_img.show()

print("Đã khôi phục thành công! Hãy kiểm tra file flag.png")