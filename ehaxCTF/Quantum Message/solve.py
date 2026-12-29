import numpy as np
from scipy.io import wavfile

def decode_to_ascii(bit_str, order='msb'):
    text = ""
    for i in range(0, len(bit_str) - 7, 8):
        byte = bit_str[i:i+8]
        if order == 'lsb': byte = byte[::-1]
        text += chr(int(byte, 2))
    return text

# Load file
fs, data = wavfile.read('challenge.wav')
if len(data.shape) > 1: data = data[:, 0]
data = data.astype(np.float32)

# Tham số chuẩn từ đề bài và ảnh của bạn
bit_len = int(fs * 0.02) # 20ms
threshold = 2500         # Ngưỡng tần số giữa bit 0 và 1

# Tìm điểm bắt đầu thực sự (nơi âm thanh bắt đầu lớn)
start_sample = np.where(np.abs(data) > 0.05)[0][0]
print(f"[*] Bắt đầu giải mã từ sample: {start_sample}")

# Thử dịch chuyển điểm bắt đầu (fine-tuning) để tránh lệch khung
for fine_tune in range(0, 500, 50): # Thử dịch chuyển nhẹ điểm bắt đầu
    bits = ""
    current_pos = start_sample + fine_tune
    
    while current_pos + bit_len < len(data):
        chunk = data[current_pos : current_pos + bit_len]
        fft = np.abs(np.fft.rfft(chunk))
        freqs = np.fft.rfftfreq(bit_len, 1/fs)
        
        peak_freq = freqs[np.argmax(fft)]
        bits += "1" if peak_freq > threshold else "0"
        current_pos += bit_len

    # Kiểm tra cả 2 trường hợp bit thuận và bit đảo
    for b_stream in [bits, "".join('1' if b == '0' else '0' for b in bits)]:
        for offset in range(8):
            for order in ['msb', 'lsb']:
                res = decode_to_ascii(b_stream[offset:], order)
                if "ehax{" in res:
                    print(f"\n[!] BINGO (FineTune {fine_tune}, Offset {offset}, {order}):")
                    print(f"FLAG: {res[res.find('ehax{'):].split('}')[0] + '}'}")
                    exit()