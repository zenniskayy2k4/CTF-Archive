import struct
import zlib

def fix_png_height(filename, new_height):
    with open(filename, 'rb') as f:
        data = bytearray(f.read())
    
    # PNG signature (8 bytes) + IHDR length (4 bytes) + "IHDR" (4 bytes)
    # Width nằm ở offset 16, Height nằm ở offset 20
    struct.pack_into('>I', data, 20, new_height)
    
    # Cần tính lại CRC cho chunk IHDR (từ offset 12 đến 29) để file không bị lỗi
    new_crc = zlib.crc32(data[12:29]) & 0xffffffff
    struct.pack_into('>I', data, 29, new_crc)
    
    with open('flag.png', 'wb') as f:
        f.write(data)
    print(f"[*] Đã tạo flag.png với chiều cao {new_height}. Hãy mở thử nhé!")

fix_png_height('image.png', 2000)