import numpy as np
from scipy.io import wavfile
from scipy.fft import fft, fftfreq

def extract_key_from_audio(wav_path):
    sample_rate, data = wavfile.read(wav_path)
    # Trích xuất channel đầu tiên nếu là âm thanh stereo
    if len(data.shape) > 1:
        data = data[:, 0]

    # Chia âm thanh thành các chunk (ước lượng 0.5s cho mỗi nốt nhạc)
    # Bạn có thể cần tinh chỉnh chunk_size nếu các nốt nhạc phát nhanh hoặc chậm hơn
    chunk_size = sample_rate
    key = bytearray()

    for i in range(0, len(data), chunk_size):
        chunk = data[i:i + chunk_size]
        if len(chunk) < chunk_size // 2:
            break
        
        # Dùng FFT để phân tích phổ tần số
        yf = fft(chunk)
        xf = fftfreq(len(chunk), 1 / sample_rate)
        
        # Lấy đỉnh tần số cao nhất (Dominant frequency)
        idx = np.argmax(np.abs(yf[:len(chunk)//2]))
        freq = abs(xf[idx])
        
        if freq > 20: 
            # TH1: Tần số là mã ASCII trực tiếp (có thể cần freq / 10 tùy bài)
            ascii_val = int(round(freq)) % 256
            
            # TH2: Mở comment dòng dưới nếu key được mã hóa theo chuẩn MIDI note
            # ascii_val = int(round(69 + 12 * np.log2(freq / 440.0)))
            
            if len(key) == 0 or ascii_val != key[-1]:
                key.append(ascii_val)
            
    return key

def solve():
    print("[*] Đang phân tích âm thanh và trích xuất key...")
    key = extract_key_from_audio("melody.wav")
    print(f"[+] Raw Key (bytes): {key}")

    print("[*] Đang giải mã ciphertext...")
    with open("ciphertext.bin", "rb") as f:
        ct = f.read()

    # XOR Decryption
    flag = bytearray()
    for i in range(len(ct)):
        flag.append(ct[i] ^ key[i % len(key)])
    
    print(f"\n[+] FLAG TÌM ĐƯỢC: {flag.decode('utf-8', errors='ignore')}")

if __name__ == "__main__":
    solve()