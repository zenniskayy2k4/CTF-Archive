with open('weird_file.thc', 'rb') as f:
    data = f.read()

# Lấy tất cả các byte ASCII (A-Z, a-z) bỏ qua emoji (f0 9f 91 ...)
full_key = "".join([chr(b) for b in data if b < 128])
print(full_key[:50]) # Xem thử 50 ký tự đầu
with open('extracted_key.txt', 'w') as f:
    f.write(full_key)