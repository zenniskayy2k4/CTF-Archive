with open("canvas.ppm", "rb") as f:
    # Bỏ qua 3 dòng header mặc định của định dạng PPM (Magic number, Kích thước, Max color)
    f.readline()
    f.readline()
    f.readline()
    
    # Đọc toàn bộ dữ liệu pixel còn lại
    data = f.read()

# Lấy bit cuối cùng của từng byte (dùng phép toán thao tác bit AND 1)
bits = [str(b & 1) for b in data]
bit_string = "".join(bits)

# Gom 8 bits liền kề thành 1 ký tự và lưu vào mảng
extracted_bytes = []
for i in range(0, len(bit_string), 8):
    byte_str = bit_string[i:i+8]
    if len(byte_str) == 8:
        extracted_bytes.append(int(byte_str, 2))

# Chuyển mảng byte thành chuỗi và in ra 100 ký tự đầu tiên
extracted_data = bytes(extracted_bytes)
print(extracted_data[:100])