import numpy as np
import matplotlib.pyplot as plt
from scipy.signal import find_peaks

sample_rate = 500000

# Đọc file IQ
data = np.fromfile('station_c.sigmf-data', dtype=np.complex64)

# Tính công suất tín hiệu (Magnitude)
power = np.abs(data)

# Do nhiễu, cần tính trung bình trượt (Moving Average) để làm mượt đồ thị
window = 5000
power_smooth = np.convolve(power, np.ones(window)/window, mode='valid')

# Tìm các đỉnh sóng
peaks, _ = find_peaks(power_smooth, distance=sample_rate/2, prominence=0.01) # Tuỳ chỉnh tham số nếu cần

# Vẽ ra để kiểm tra
plt.plot(power_smooth)
plt.plot(peaks, power_smooth[peaks], "x")
plt.title("Tín hiệu trạm A")
plt.show()

# In ra các giá trị chính xác
print("Vị trí các đỉnh (samples):", peaks)

if len(peaks) >= 2:
    T_peak = peaks[0]
    T_rot = peaks[1] - peaks[0]
    angle = (T_peak / T_rot) * 360
    print(f"====================================")
    print(f"Chu kỳ quay (T_rot): {T_rot} samples")
    print(f"Đỉnh đầu tiên (T_peak): {T_peak} samples")
    print(f"Góc hướng của trạm: {angle:.2f} độ")
    print(f"====================================")