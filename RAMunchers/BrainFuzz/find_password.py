import struct
import math

with open('output.bin', 'rb') as f:
    data = f.read()

# Cắt thành các khối 64-bit (8 bytes)
chunks = [data[i:i+8] for i in range(0, len(data), 8) if len(data[i:i+8]) == 8]

binary = ""
for chunk in chunks:
    # Nếu là NaN/Khoảng trống -> bit 0
    if chunk == b'\xff' * 8:
        binary += "0"
    else:
        val = struct.unpack('<d', chunk)[0]
        if math.isnan(val):
            binary += "0"
        else:
            # Nếu là dữ liệu hợp lệ -> bit 1
            binary += "1"

# Ép 8 bit thành 1 ký tự ASCII
flag = ""

for i in range(0, len(binary), 8):
    byte_str = binary[i:i+8]
    
    # Trường hợp 1: Trắng là 1, Đen là 0
    flag += chr(int(byte_str, 2))
    
print(f"Password:{flag}")