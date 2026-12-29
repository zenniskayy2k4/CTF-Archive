# Đọc toàn bộ nội dung file gốc
with open("Rusted_nail", "rb") as f:
    data = bytearray(f.read())

# Vị trí (offset) của lệnh nhảy JZ
offset = 0x1be90

# Ghi đè 6 bytes bắt đầu từ offset này bằng NOP (0x90)
for i in range(6):
    data[offset + i] = 0x90

# Lưu ra file mới
with open("rusted_nail_patched", "wb") as f:
    f.write(data)

print("Patch thành công! File mới: rusted_nail_patched")