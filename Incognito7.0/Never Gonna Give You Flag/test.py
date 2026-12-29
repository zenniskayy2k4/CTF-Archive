import re

with open("chall.txt", "rb") as f:
    data = f.read()

# Tìm vị trí thực sự của ZIP (PK\x03\x04)
# Nếu tác giả đổi PK thành ww, ta sẽ tìm ww\x03\x04 (hex: 77 77 03 04)
zip_headers = [m.start() for m in re.finditer(b"\x50\x4B\x03\x04", data)]

if zip_headers:
    start = zip_headers[0]
    with open("final_challenge.zip", "wb") as f_out:
        f_out.write(data[start:])
    print(f"Đã trích xuất thành công ZIP tại offset {hex(start)}")
else:
    print("Không tìm thấy PK header. Thử tìm với 'ww'...")
    # Thử thay thế nếu tác giả dùng kỹ thuật obfuscation
    fixed_data = data.replace(b"wwz\\", b"PK\x03\x04")
    with open("fixed_challenge.zip", "wb") as f_out:
        f_out.write(fixed_data)