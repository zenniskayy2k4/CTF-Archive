from pydub import AudioSegment

file_name = "121gigawatts.wav"
print(f"Đang đọc file {file_name}...")
audio = AudioSegment.from_wav(file_name)

# Chia đều file thành 5 đoạn
total_duration_ms = len(audio)
chunk_length_ms = total_duration_ms // 5

print(f"Tổng thời gian: {total_duration_ms / 1000} giây")
print(f"Mỗi phần sẽ dài: {chunk_length_ms / 1000} giây")

for i in range(5):
    # Cắt từng đoạn
    start_time = i * chunk_length_ms
    end_time = (i + 1) * chunk_length_ms
    chunk = audio[start_time:end_time]
    
    # Xuất ra file
    out_name = f"part_{i+1}.wav"
    chunk.export(out_name, format="wav")
    print(f"Đã xuất: {out_name}")

print("Xong! Bây giờ bạn có thể upload từng file lên web để decode.")