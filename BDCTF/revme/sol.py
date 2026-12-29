# Dữ liệu của flag bị mã hóa, copy từ file listing
enc_flag_bytes = [
    0xe8, 0xee, 0xf9, 0xef, 0xe9, 0xd1, 0xd8, 0x99, 0xfc, 0xf5, 
    0xc7, 0x99, 0xf5, 0xeb, 0xd9, 0xe7, 0xf5, 0xe8, 0xee, 0xd7
]

# Key giải mã chúng ta tìm được
key = 0xAA

# Tạo một mảng để chứa các byte đã giải mã
decrypted_flag = bytearray()

# Vòng lặp qua từng byte của flag bị mã hóa
for byte in enc_flag_bytes:
  # Áp dụng phép toán XOR với key
  decrypted_byte = byte ^ key
  # Thêm byte đã giải mã vào kết quả
  decrypted_flag.append(decrypted_byte)

# In ra kết quả dưới dạng chuỗi ký tự
print(decrypted_flag.decode())