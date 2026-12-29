import wave

# --- Cấu hình ---
# DÙNG FILE ÂM THANH GỐC
WAV_FILE = "chant_of_the_drones.wav" 
NOISE_DURATION_SECONDS = 5
PAYLOAD_SIZE_HINT_BYTES = 32

def giai_ma_forensics_final_correct():
    # Yêu cầu người dùng nhập khóa XOR tìm được từ bước 500Hz/1000Hz
    xor_key = input("[?] Vui lòng nhập khóa XOR (tìm được từ âm 500/1000Hz): ")
    if not xor_key:
        print("[!] Khóa không được để trống. Thoát chương trình.")
        return

    try:
        # Mở file WAV GỐC
        with wave.open(WAV_FILE, mode='rb') as wav_file:
            params = wav_file.getparams()
            n_channels, sampwidth, framerate, n_frames, _, _ = params
            
            print(f"[*] Đọc file gốc: '{WAV_FILE}'")
            print(f"[*] Thông tin file: {n_channels} kênh, {sampwidth*8}-bit, {framerate}Hz")

            # Tính toán và di chuyển đến đoạn nhiễu ở CUỐI file
            frames_in_duration = framerate * NOISE_DURATION_SECONDS
            start_frame = n_frames - frames_in_duration
            wav_file.setpos(start_frame)
            
            audio_frames = wav_file.readframes(frames_in_duration)
            
            print(f"[*] Đang đọc {len(audio_frames)} byte từ cuối file.")

            # Trích xuất LSB
            extracted_bits = ""
            for byte in audio_frames:
                extracted_bits += str(byte & 1)

            # Gom các bit thành byte
            extracted_bytes = bytearray()
            for i in range(0, len(extracted_bits), 8):
                byte_str = extracted_bits[i:i+8]
                if len(byte_str) == 8:
                    extracted_bytes.append(int(byte_str, 2))
            
            print(f"[*] Đã trích xuất được {len(extracted_bytes)} byte dữ liệu ẩn từ LSB.")
            
            data_to_decrypt = extracted_bytes[:PAYLOAD_SIZE_HINT_BYTES]

            # Giải mã XOR với khóa đúng
            decrypted_data = bytearray()
            key_bytes = xor_key.encode('ascii')
            for i in range(len(data_to_decrypt)):
                decrypted_char = data_to_decrypt[i] ^ key_bytes[i % len(key_bytes)]
                decrypted_data.append(decrypted_char)
                
            flag = decrypted_data.decode('ascii', errors='replace')
            print("\n" + "="*40)
            print(f"[*] Cờ (Flag) cuối cùng: {flag}")
            print("="*40)

    except FileNotFoundError:
        print(f"[!] Lỗi: Không tìm thấy file '{WAV_FILE}'.")
    except Exception as e:
        print(f"[!] Đã xảy ra lỗi không mong muốn: {e}")

# Chạy trình giải mã
giai_ma_forensics_final_correct()