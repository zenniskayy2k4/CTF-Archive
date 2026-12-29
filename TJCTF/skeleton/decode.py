# Đọc file đã giải mã
with open("decrypted.bin", "rb") as f:
    data = f.read()

# Cắt bỏ 12 byte đầu tiên và lưu thành file JPG
with open("flag.jpg", "wb") as f:
    f.write(data[12:])

print("Đã lấy được ảnh thành công! Hãy mở file flag.jpg")