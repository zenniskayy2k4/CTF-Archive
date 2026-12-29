import numpy as np
from scipy.io import wavfile

def decode_dtmf(file_path):
    # Đọc file âm thanh
    sample_rate, data = wavfile.read(file_path)
    
    # Nếu file là stereo (2 kênh), mix lại thành mono
    if len(data.shape) > 1:
        data = np.mean(data, axis=1)
        
    # Ma trận tần số DTMF (Row, Col) -> Ký tự
    dtmf_table = {
        (697, 1209): "1", (697, 1336): "2", (697, 1477): "3", (697, 1633): "A",
        (770, 1209): "4", (770, 1336): "5", (770, 1477): "6", (770, 1633): "B",
        (852, 1209): "7", (852, 1336): "8", (852, 1477): "9", (852, 1633): "C",
        (941, 1209): "*", (941, 1336): "0", (941, 1477): "#", (941, 1633): "D"
    }
    
    row_freqs = [697, 770, 852, 941]
    col_freqs = [1209, 1336, 1477, 1633]
    
    # Cắt file ra từng đoạn 0.1 giây để phân tích
    chunk_size = int(sample_rate * 0.1) 
    result = ""
    last_char = None
    
    for i in range(0, len(data), chunk_size):
        chunk = data[i:i+chunk_size]
        if len(chunk) < chunk_size:
            continue
            
        # Áp dụng FFT để chuyển sang miền tần số
        fft_data = np.abs(np.fft.rfft(chunk))
        freqs = np.fft.rfftfreq(len(chunk), 1.0 / sample_rate)
        
        # Tìm biên độ (amplitude) mạnh nhất ở các tần số hàng ngang (Row)
        max_row_amp, best_row = 0, 0
        for r in row_freqs:
            idx = np.abs(freqs - r).argmin() # Tìm index của tần số gần r nhất
            if fft_data[idx] > max_row_amp:
                max_row_amp = fft_data[idx]
                best_row = r
                
        # Tìm biên độ mạnh nhất ở các tần số cột dọc (Col)
        max_col_amp, best_col = 0, 0
        for c in col_freqs:
            idx = np.abs(freqs - c).argmin()
            if fft_data[idx] > max_col_amp:
                max_col_amp = fft_data[idx]
                best_col = c
        
        # Threshold lọc nhiễu (Bạn có thể tăng/giảm số này tùy vào độ ồn của file wav)
        threshold = 50000 
        
        if max_row_amp > threshold and max_col_amp > threshold:
            char = dtmf_table.get((best_row, best_col), "")
            # Tránh in lặp lại nếu tiếng bấm giữ dài hơn 0.1 giây
            if char and char != last_char:
                result += char
            last_char = char
        else:
            # Khoảng lặng giữa các lần bấm
            last_char = None
            
    return result

if __name__ == "__main__":
    file_name = "beep_beep_boop.wav"
    print(f"Đang phân tích {file_name}...")
    secret_code = decode_dtmf(file_name)
    print("Chuỗi phím bấm thu được:", secret_code)