# Mảng chứa 3 khóa cho 3 kênh màu RGB
keys = [
    [0xbe, 0x3e, 0x1e, 0xf8, 0x90],           # Khóa kênh 0 - Độ dài 5
    [0xf5, 0x6c, 0xcc, 0xf3, 0x22, 0xcd],     # Khóa kênh 1 - Độ dài 6
    [0xca, 0x08, 0x02, 0x9f, 0xb9, 0x0f, 0x36] # Khóa kênh 2 - Độ dài 7
]

with open("window.bin", "rb") as f:
    enc = bytearray(f.read())

dec = bytearray(len(enc))

for i in range(len(enc)):
    p = i // 3          # Lấy index của Pixel
    ch = i % 3          # Lấy index của kênh màu (0, 1 hoặc 2)
    
    # Lấy byte key tương ứng theo kênh và vị trí pixel 
    current_key = keys[ch][p % len(keys[ch])]
    
    # Giải mã
    dec[i] = enc[i] ^ current_key

with open("window.png", "wb") as f:
    f.write(dec)

print("Đã giải mã thành công! Hãy mở file window.png để đọc cờ (flag).")