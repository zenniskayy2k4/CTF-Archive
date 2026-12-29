with open("PROG.8xp", "rb") as f:
    data = f.read()

# Tìm vị trí bắt đầu của ASM (sau byte BB 6D)
start_index = data.find(b'\xBB\x6D') + 2
asm_code = data[start_index:]

with open("code.bin", "wb") as f:
    f.write(asm_code)
print("Đã trích xuất thành công code.bin")