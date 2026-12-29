# def decrypt():
#     # 16 bytes key tìm được tại DAT_00200240
#     key = bytes.fromhex("A269303AFF1146FFA2503DDD5906621F")
    
#     # Kích thước khối dữ liệu (0x599a8)
#     data_size = 0x599a8
    
#     # Offset của dữ liệu mã hóa trong file (thường là địa chỉ Ghidra - Base)
#     # Bạn hãy kiểm tra lại offset này trong công cụ hex editor nếu không chạy đúng
#     file_offset = 0x465 

#     try:
#         with open("buried_treasure", "rb") as f:
#             f.seek(file_offset)
#             ciphertext = f.read(data_size)
            
#         decrypted = bytearray()
#         for i in range(len(ciphertext)):
#             decrypted.append(ciphertext[i] ^ key[i % 16])
            
#         with open("layer2_extracted.elf", "wb") as out:
#             out.write(decrypted)
            
#         print("Đã giải mã thành công! File lưu tại: layer2_extracted.elf")
        
#     except FileNotFoundError:
#         print("Hãy đảm bảo file 'buried_treasure' nằm cùng thư mục.")

# decrypt()

# def extract_layer_3():
#     # Key mới lấy từ DAT_00200240 của Layer 2
#     key = bytes.fromhex("A0EDD7D399DC1DD21547FC373EE678D9")
    
#     # Kích thước dữ liệu layer 3
#     data_size = 0x556c0
    
#     # Offset của dữ liệu mã hóa trong file Layer 2
#     # Thường là địa chỉ Ghidra (0x200465) - địa chỉ Base (0x200000) = 0x465
#     file_offset = 0x465 

#     try:
#         with open("layer2_extracted.elf", "rb") as f:
#             f.seek(file_offset)
#             ciphertext = f.read(data_size)
            
#         if len(ciphertext) < data_size:
#             print("Lỗi: Không đọc đủ dữ liệu. Kiểm tra lại file_offset hoặc file đầu vào.")
#             return

#         decrypted = bytearray()
#         for i in range(len(ciphertext)):
#             decrypted.append(ciphertext[i] ^ key[i % 16])
            
#         with open("layer3.elf", "wb") as out:
#             out.write(decrypted)
            
#         print("Giải mã Layer 3 thành công! File: layer3.elf")
#         print("Hãy kiểm tra file này bằng lệnh: file layer3.elf")
        
#     except FileNotFoundError:
#         print("Lỗi: Không tìm thấy file layer2_extracted.elf")

# extract_layer_3()

def rc4_decrypt(key, data):
    # KSA (Key Scheduling Algorithm)
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    
    # PRGA (Pseudo-Random Generation Algorithm)
    i = 0
    j = 0
    res = bytearray()
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        res.append(byte ^ S[(S[i] + S[j]) % 256])
    return res

# Thông số Layer 3
key = bytes.fromhex("36fc7d0661af8a952cae999e759eb285")
data_size = 0x512f8
file_offset = 0x485 # Offset của byte 'F3' trong file layer3

with open("layer3.elf", "rb") as f:
    f.seek(file_offset)
    ciphertext = f.read(data_size)

decrypted = rc4_decrypt(key, ciphertext)

with open("layer4.elf", "wb") as out:
    out.write(decrypted)

print("Đã giải mã Layer 4! Kiểm tra file: layer4.elf")