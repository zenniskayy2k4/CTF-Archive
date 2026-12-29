import numpy as np
import matplotlib.pyplot as plt
from scipy.io import wavfile

def solve_raster_scan(file_path):
    # 1. Đọc file
    samplerate, data = wavfile.read(file_path)
    
    # Chuyển sang float
    x = data[:, 0].astype(float)
    y = data[:, 1].astype(float)

    # 2. Tính toán "Ink" (Mực)
    # Flag thường nằm ở sự thay đổi âm lượng (Amplitude)
    # Chúng ta lấy giá trị tuyệt đối của cả 2 kênh để làm độ sáng
    intensity = np.abs(x) + np.abs(y)
    
    # Chuẩn hóa độ sáng về khoảng 0-1
    intensity = (intensity - intensity.min()) / (intensity.max() - intensity.min())

    # 3. Vẽ hình
    plt.figure(figsize=(15, 15), facecolor='black')

    # Dùng scatter nhưng gán color/alpha theo intensity
    # s=0.05 là kích thước điểm siêu nhỏ để tránh bị đè màu
    # cmap='hot' hoặc 'gray' thường dễ đọc Flag nhất
    plt.scatter(x, y, c=intensity, cmap='hot', s=0.01, alpha=0.1)

    plt.axis('equal')
    plt.axis('off')
    
    plt.savefig("the_devil_sigil.png", bbox_inches='tight', pad_inches=0, facecolor='black', dpi=400)
    print("Đã vẽ xong! Hãy mở file 'the_devil_sigil.png' và zoom kỹ vào.")

solve_raster_scan('evidence_4b.wav')