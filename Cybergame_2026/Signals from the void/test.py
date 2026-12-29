import cv2
import numpy as np

# Đọc ảnh kết quả XOR
img = cv2.imread("result.png", cv2.IMREAD_GRAYSCALE)
if img is None:
    print("Không đọc được result.png")
else:
    # Lọc median
    median = cv2.medianBlur(img, 5)  # kernel 3x3
    # Nhị phân hóa
    _, thresh = cv2.threshold(median, 127, 255, cv2.THRESH_BINARY)
    cv2.imwrite("xor_median.png", median)
    cv2.imwrite("xor_thresh.png", thresh)