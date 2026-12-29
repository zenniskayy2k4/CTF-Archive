import cv2
import numpy as np

# Đọc ảnh alpha_0 trích xuất từ stegoveritas
img = cv2.imread('alpha_0.png', 0)

# Sử dụng Median Blur để lọc bỏ nhiễu ký tự
denoised = cv2.medianBlur(img, 5)

# Áp dụng Threshold để làm sắc nét nét chữ
_, final = cv2.threshold(denoised, 127, 255, cv2.THRESH_BINARY_INV)

cv2.imwrite('solved_flag.png', final)