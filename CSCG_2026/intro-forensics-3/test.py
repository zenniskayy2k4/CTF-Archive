import zlib, struct

data = open('intro-forensics-3', 'rb').read()

# Thu thập TẤT CẢ chunk trong toàn bộ file (kể cả sau IEND)
all_chunks = []
pos = 8
while pos + 8 <= len(data):
    length = int.from_bytes(data[pos:pos+4], 'big')
    if length > 500000:
        pos += 1; continue
    chunk_type = data[pos+4:pos+8]
    if not all(32 <= b <= 122 for b in chunk_type):
        pos += 1; continue
    if pos + 8 + length + 4 > len(data):
        break
    chunk_content = data[pos+8:pos+8+length]
    original_idx = int.from_bytes(data[pos+8+length:pos+8+length+4], 'big')
    if chunk_type in [b'IHDR', b'IDAT', b'IEND', b'bKGD', b'cHRM']:
        all_chunks.append((original_idx, chunk_type, length, chunk_content))
        pos += 4 + 4 + length + 4
    else:
        pos += 1

# Sắp xếp theo index gốc (lưu trong trường CRC)
all_chunks.sort(key=lambda x: x[0])

# Tái tạo PNG với CRC đúng
output = data[:8]
for idx, chunk_type, length, chunk_content in all_chunks:
    crc = zlib.crc32(chunk_type + chunk_content) & 0xFFFFFFFF
    output += struct.pack('>I', length) + chunk_type + chunk_content + struct.pack('>I', crc)

open('flag.png', 'wb').write(output)