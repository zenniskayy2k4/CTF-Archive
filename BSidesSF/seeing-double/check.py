# Đọc file gốc
with open('flag.ppnngg', 'rb') as f:
    data = f.read()

# Tách 2 luồng byte
part1 = data[0::2]
part2 = data[1::2]

# XOR 2 luồng lại với nhau
# Lưu ý: Dùng zip để lấy độ dài của phần ngắn nhất
xor_res = bytes(a ^ b for a, b in zip(part1, part2))

# Lưu kết quả thành file .tga
with open('extracted_flag.tga', 'wb') as f:
    f.write(xor_res)

print("Đã tạo file extracted_flag.tga. Hãy mở nó để xem Flag!")