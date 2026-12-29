import cv2
import numpy as np
import os
import glob

# Đường dẫn thư mục ảnh
path = "./img/"  # thay bằng đường dẫn chứa các ảnh img_*.png
files = glob.glob(os.path.join(path, "img_*.png"))
print(f"Tổng số ảnh: {len(files)}")

# Hàm lấy giá trị số từ tên file (phần hex)
def hex_key(fname):
    basename = os.path.basename(fname)
    hex_part = basename.split('_')[1].split('.')[0]
    return int(hex_part, 16)

# Sắp xếp
files_sorted = sorted(files, key=hex_key)

# Đọc ảnh đầu tiên để biết kích thước và số kênh
first = cv2.imread(files_sorted[0])
if first is None:
    print("Không đọc được ảnh đầu tiên")
    exit()
h, w = first.shape[:2]
is_color = len(first.shape) == 3
if is_color:
    accum = np.zeros((h, w, 3), dtype=np.uint8)
else:
    accum = np.zeros((h, w), dtype=np.uint8)

# XOR tích lũy
for f in files_sorted:
    img = cv2.imread(f)
    if img is None:
        continue
    if is_color:
        # XOR từng kênh
        accum = cv2.bitwise_xor(accum, img)
    else:
        accum = cv2.bitwise_xor(accum, img)

# Lưu ảnh XOR thô
cv2.imwrite("xor_raw.png", accum)

# Làm sạch
gray = accum if not is_color else cv2.cvtColor(accum, cv2.COLOR_BGR2GRAY)
# Median blur để giảm nhiễu
blur = cv2.medianBlur(gray, 3)  # có thể thử 5
# Ngưỡng Otsu
_, thresh = cv2.threshold(blur, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
# Morphology mở để loại bỏ nhiễu nhỏ
kernel = np.ones((2,2), np.uint8)
opening = cv2.morphologyEx(thresh, cv2.MORPH_OPEN, kernel)

cv2.imwrite("xor_cleaned.png", opening)
print("Đã lưu xor_cleaned.png")