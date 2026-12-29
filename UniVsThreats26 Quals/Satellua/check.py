import struct

with open("extracted.luac", "rb") as f:
    data = f.read()

print("[*] ĐANG QUÉT HẰNG SỐ TOÁN HỌC TỪ BYTECODE...")
for i in range(len(data) - 8):
    # Trong Lua 5.4, 0x13 là cờ đánh dấu một hằng số nguyên (Integer)
    if data[i] == 0x13: 
        val = struct.unpack("<q", data[i+1:i+9])[0]
        # Lọc ra các con số lớn (đặc trưng của thuật toán PRNG)
        if val > 10000 or val < -10000:
            print(f"[+] Tìm thấy Hằng số Nguyên: {val} (Hex: {hex(val)})")
            
    # 0x03 là cờ đánh dấu hằng số thực (Double) - đôi khi Lua lưu số nguyên dưới dạng double
    elif data[i] == 0x03: 
        val = struct.unpack("<d", data[i+1:i+9])[0]
        if val.is_integer() and (val > 10000 or val < -10000):
            print(f"[+] Tìm thấy Hằng số Thực: {int(val)} (Hex: {hex(int(val))})")