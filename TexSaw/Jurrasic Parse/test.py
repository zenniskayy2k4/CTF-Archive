import numpy as np
from PIL import Image

# Đọc ảnh và thiết lập mảng dạng [Channels, Height, Width] như trong APL
omega = np.array(Image.open('STEGOSAURUS.png')) / 255.0
omega2 = np.transpose(omega, (2, 0, 1)) # shape[3, 141, 162]

# ⌊⍵×255
arr = np.floor(omega2 * 255).astype(int)

# ⍉ (Chuyển vị)
arr = np.transpose(arr) 

# ⌊/⍤1 (Tìm min theo axis cuối cùng - gộp màu)
arr = np.min(arr, axis=-1)

# ⌽ (Lật ngược theo axis cuối cùng)
arr = np.flip(arr, axis=-1)

# (3⍴⍴⍵)⍴ (Định hình lại mảng về shape ban đầu[3, 141, 162])
target_shape = list(np.shape(omega2))
flat_arr = arr.flatten() 
tiled = np.resize(flat_arr, np.prod(target_shape))
arr = tiled.reshape(target_shape)

# 42⌽ (Cuộn mảng đi 42 vị trí theo chiều cuối cùng)
arr = np.roll(arr, -42, axis=-1)

# ∊ (Làm phẳng mảng)
flat = arr.flatten()

# [...] Dùng mảng index (Trừ 1 do APL index bắt đầu từ 1, Python bắt đầu từ 0)
indices = np.array([46, 53, 88, 243, 57, 43, 156, 6, 46, 53, 5, 10, 243, 1, 77, 39, 77, 243, 54, 166, 57, 46, 243, 54, 23, 313, 51, 136, 53, 6, 87]) - 1

# In flag
flag = "".join(chr(c) for c in flat[indices])
print(flag)