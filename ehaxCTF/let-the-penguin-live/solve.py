import numpy as np
from scipy.io import wavfile

def extract_individual():
    # 1. Đọc 2 file wav (đảm bảo 2 file cùng độ dài và sample rate)
    rate1, data_crowd = wavfile.read('crowd.wav')
    rate2, data_individual = wavfile.read('individual.wav')

    # Đảm bảo data cùng kiểu dữ liệu float để tính toán chính xác
    crowd = data_crowd.astype(np.float32)
    individual = data_individual.astype(np.float32)

    # 2. Thực hiện phép trừ (Triệt tiêu những phần giống nhau)
    # individual - crowd = phần âm thanh bí ẩn
    diff = individual - crowd

    # 3. Khuếch đại âm thanh (Normalization)
    # Vì bạn nói nó rất nhỏ, chúng ta sẽ đẩy nó lên mức tối đa mà không bị rè
    max_val = np.max(np.abs(diff))
    if max_val > 0:
        diff = diff / max_val

    # Chuyển về định dạng 16-bit PCM để lưu file
    diff_int16 = (diff * 32767).astype(np.int16)

    # 4. Lưu kết quả
    wavfile.write('extracted_individual.wav', rate1, diff_int16)
    print("Xong! Hãy nghe file 'extracted_individual.wav'")

if __name__ == "__main__":
    extract_individual()