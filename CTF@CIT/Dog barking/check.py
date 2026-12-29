import numpy as np
from scipy.io import wavfile
from scipy.signal import find_peaks

def decode_dog_barks(file_path):
    print(f"Đang xử lý file: {file_path}...")
    sample_rate, data = wavfile.read(file_path)

    # Đảm bảo đọc kênh Mono
    if len(data.shape) > 1:
        data = data[:, 0]

    # --- BƯỚC 1: TÌM VỊ TRÍ CÁC ĐỈNH TIẾNG SỦA ---
    data_abs = np.abs(data)
    window_size = int(sample_rate * 0.05) 
    data_env = np.convolve(data_abs, np.ones(window_size)/window_size, mode='same')
    
    # Bắt mốc 400 tiếng sủa
    peaks, _ = find_peaks(data_env, height=np.max(data_env)*0.05, distance=sample_rate * 0.08)

    # --- BƯỚC 2: PHÂN TÍCH CAO ĐỘ (FFT) CHUYỂN HÓA THÀNH NHỊ PHÂN ---
    binary_string = ""
    
    for p in peaks:
        # Lấy 1 frame 50ms tại đỉnh sóng
        start = max(0, p - int(sample_rate * 0.025))
        end = min(len(data), p + int(sample_rate * 0.025))
        segment = data[start:end]
        
        # Biến đổi Fourier (FFT) để tìm tần số
        n = len(segment)
        if n == 0: continue
        fft_result = np.abs(np.fft.rfft(segment))
        freqs = np.fft.rfftfreq(n, 1/sample_rate)
        
        valid_idx = freqs > 100 # Bỏ qua tạp âm dưới 100Hz
        if any(valid_idx):
            peak_freq_idx = np.argmax(fft_result[valid_idx])
            dominant_freq = freqs[valid_idx][peak_freq_idx]
            
            # --- LOGIC DỊCH MÃ BÍ MẬT CỦA BÀI CTF ---
            if 480 <= dominant_freq <= 520:
                binary_string += "0"  # Tiếng sủa trầm (500Hz) = Bit 0
            elif 580 <= dominant_freq <= 620:
                binary_string += "1"  # Tiếng sủa thanh (600Hz) = Bit 1
            # Bỏ qua hoàn toàn các dải 540Hz (Nhép) và 1060Hz (Đuôi âm vang)

    print(f"Đã lọc ra đúng {len(binary_string)} bits dữ liệu hợp lệ.")

    # --- BƯỚC 3: DỊCH CHUỖI NHỊ PHÂN SANG ASCII ---
    flag = ""
    for i in range(0, len(binary_string), 8):
        byte = binary_string[i:i+8]
        if len(byte) == 8: 
            flag += chr(int(byte, 2))

    print(f"\nFlag: {flag}")

if __name__ == "__main__":
    decode_dog_barks('challenge.wav')