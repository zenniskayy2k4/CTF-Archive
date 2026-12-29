import cv2
from stego_lsb.LSBSteg import LSBSteg

try:
    # Đọc ảnh
    img = cv2.imread("output.png")
    steg = LSBSteg(img)
    
    # Giải mã văn bản ẩn
    text_data = steg.decode_text()
    print("🌟 THÀNH CÔNG (stego-lsb):", text_data)
except Exception as e:
    print("Không tìm thấy dữ liệu từ stego-lsb:", e)