with open('blank.txt', 'rb') as f:
    data = f.read()

# CHỈ giữ lại Space (32), Tab (9) và Linefeed (10)
cleaned = bytes([b for b in data if b in (9, 10, 32)])

with open('clean.ws', 'wb') as f:
    f.write(cleaned)

print("Đã tạo file clean.ws thành công!")