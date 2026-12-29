import wave, numpy as np
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from scipy.signal import spectrogram as sg

# Mở file wav
with wave.open('transmission.wav') as f:
    sr = f.getframerate()
    raw = f.readframes(f.getnframes())
data = np.frombuffer(raw, dtype=np.int16).astype(np.float32)/32768.0

# Điều chỉnh nperseg lên 2048 hoặc 4096 để tăng độ nét
# noverlap nên chiếm khoảng 90% nperseg
nperseg = 4096 
noverlap = int(nperseg * 0.9)

f_arr, t_arr, Sxx = sg(data, sr, nperseg=nperseg, noverlap=noverlap)

# Mở rộng dải tần lên 2500Hz để xem đủ các ký tự cao
freq_mask = (f_arr > 20) & (f_arr < 2500) 

# Tăng figsize cực rộng (40 inch) để trải dài thời gian
fig, ax = plt.subplots(figsize=(40, 10))

# Sử dụng cmap 'magma' hoặc 'inferno' để độ tương phản cao hơn
# Điều chỉnh vmin để lọc nhiễu nền (thử -80 nếu ảnh quá tối)
im = ax.pcolormesh(t_arr, f_arr[freq_mask], 
              10*np.log10(Sxx[freq_mask]+1e-10),
              shading='gouraud', cmap='magma', vmin=-90, vmax=-20)

ax.set_ylabel('Frequency (Hz)', fontsize=15)
ax.set_xlabel('Time (s)', fontsize=15)
ax.set_title('High Definition Spectrogram', fontsize=20)

# Thêm lưới để dễ căn tọa độ thời gian
ax.grid(True, alpha=0.3, color='white')

plt.tight_layout()
plt.savefig('spectrogram_hd.png', dpi=200) # Tăng DPI để zoom không vỡ
plt.close()
print("Đã xuất file spectrogram_hd.png - Hãy kiểm tra kỹ các ký tự!")