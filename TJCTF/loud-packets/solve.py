import numpy as np
from scipy.io import wavfile

def decode_absolute_truth(filename):
    sample_rate, data = wavfile.read(filename)
    if len(data.shape) > 1:
        data = data[:, 0]
        
    freq_bins = [500, 1000, 1500, 2000, 2500, 3000, 3500]
    window_size = int(sample_rate * 0.02)
    step_size = int(sample_rate * 0.01)
    
    print("[*] Đang quét toàn bộ file để tìm mốc năng lượng gốc (Global Max)...")
    global_max = 0
    
    # PASS 1: Tìm âm lượng to nhất của tín hiệu
    for i in range(0, len(data) - window_size, step_size):
        chunk = data[i:i + window_size] * np.hanning(window_size)
        fft_result = np.fft.rfft(chunk)
        fft_freqs = np.fft.rfftfreq(len(chunk), 1.0 / sample_rate)
        magnitude = np.abs(fft_result)
        
        for f in freq_bins:
            idx = np.where((fft_freqs > f - 50) & (fft_freqs < f + 50))[0]
            if len(idx) > 0:
                peak = np.max(magnitude[idx])
                if peak > global_max:
                    global_max = peak

    print(f"[*] Mốc năng lượng gốc: {global_max:.2f}")
    print("[*] Đang giải mã tín hiệu FDM...\n")

    raw_chars = []
    # Ngưỡng chung: Chỉ cần đạt 25% âm lượng tối đa là xác nhận Bit 1
    threshold = global_max * 0.25
    
    # PASS 2: Đọc dữ liệu
    for i in range(0, len(data) - window_size, step_size):
        chunk = data[i:i + window_size] * np.hanning(window_size)
        fft_result = np.fft.rfft(chunk)
        fft_freqs = np.fft.rfftfreq(len(chunk), 1.0 / sample_rate)
        magnitude = np.abs(fft_result)
        
        binary_str = ""
        for f in freq_bins:
            idx = np.where((fft_freqs > f - 50) & (fft_freqs < f + 50))[0]
            peak = np.max(magnitude[idx]) if len(idx) > 0 else 0
            
            if peak > threshold:
                binary_str = "1" + binary_str
            else:
                binary_str = "0" + binary_str
                
        if binary_str != "0000000":
            char_code = int(binary_str, 2)
            if 32 <= char_code <= 126:
                raw_chars.append(chr(char_code))
            else:
                raw_chars.append(".")
        else:
            raw_chars.append(" ")

    stream = "".join(raw_chars)
    print("[*] LUỒNG THÔ:")
    print(stream)
    
    # Hàm thu gọn ký tự (Dựa vào khoảng trống thực tế trong file WAV)
    flag = ""
    current_char = ""
    count = 0
    
    for c in raw_chars:
        if c == current_char:
            count += 1
        else:
            # Nhận chữ cái nếu nó ngân dài đủ lâu (>= 2 nhịp / 20ms)
            if count >= 2 and current_char not in [" ", "."]:
                flag += current_char
            current_char = c
            count = 1
            
    if count >= 2 and current_char not in [" ", "."]:
        flag += current_char
        
    print(f"\n[+] Flag cuối cùng: {flag}")

if __name__ == "__main__":
    decode_absolute_truth("final_secret_file.wav")