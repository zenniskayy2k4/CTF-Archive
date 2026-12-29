import numpy as np
from scipy.io import wavfile

# Các hằng số trích xuất từ Ghidra
CONST_MUL = 9.0
CONST_ADD = 500.0
XOR_KEY = 0xA5
OFFSET = 0x11
CHUNK_SIZE = 5292  # 0x14ac

def solve():
    # 1. Đọc file out.wav thu được từ đề bài
    try:
        sample_rate, data = wavfile.read('out.wav')
    except Exception as e:
        print(f"Lỗi đọc file: {e}")
        return

    flag = ""
    
    # 2. Chia nhỏ file wav thành từng đoạn (mỗi đoạn là 1 ký tự)
    for i in range(0, len(data), CHUNK_SIZE):
        chunk = data[i : i + CHUNK_SIZE]
        if len(chunk) < CHUNK_SIZE:
            break
            
        # 3. Sử dụng FFT (Fast Fourier Transform) để tìm tần số thực tế
        # Chuyển đổi sang float để tính toán chính xác
        fft_data = np.fft.fft(chunk)
        freqs = np.fft.fftfreq(len(chunk), 1/sample_rate)
        
        # Lấy tần số có biên độ lớn nhất (tần số chính của nốt nhạc)
        idx = np.argmax(np.abs(fft_data))
        freq = abs(freqs[idx])
        
        if freq == 0: continue

        # 4. Đảo ngược công thức để tìm ký tự
        # f = ((char ^ A5) + 11) * 9 + 500
        try:
            val = (freq - CONST_ADD) / CONST_MUL
            byte_val = int(round(val)) - OFFSET
            char_code = (byte_val ^ XOR_KEY) & 0xFF
            flag += chr(char_code)
        except:
            continue

    print(f"Flag: {flag}")

if __name__ == "__main__":
    solve()