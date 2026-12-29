# Đọc toàn bộ nội dung file thực thi
with open("chall", "rb") as f:
    data = f.read()

# 5 bytes đầu tiên của mảng bị mã hoá (tính từ chữ EH4X{ )
signature = bytes([0xe0, 0xea, 0x9f, 0xe8, 0xc2])

# Tìm vị trí của mảng trong file
offset = data.find(signature)

if offset != -1:
    print(f"[*] Đã tìm thấy mảng mã hoá tại offset: {hex(offset)}")
    
    # Lấy ra đúng 35 bytes (độ dài flag là 0x23)
    encrypted_data = data[offset : offset + 35]
    
    flag = ""
    for i in range(35):
        # Giải mã: DAT[i] ^ (i * 7) ^ 0xa5
        char_code = encrypted_data[i] ^ ((i * 7) & 0xFF) ^ 0xa5
        flag += chr(char_code)
        
    print(f"\nFlag: {flag}")
else:
    print("[-] Không tìm thấy signature trong file!")