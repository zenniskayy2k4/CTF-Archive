import base64

with open('velvet-table', 'rb') as f:
    b64_data = base64.b64encode(f.read()).decode('utf-8')

with open('dump.txt', 'w') as f:
    f.write(b64_data)

print("Đã dump xong! Kích thước khoảng 22KB.")
print("Bạn hãy mở file dump.txt, copy TOÀN BỘ nội dung và gửi lại cho mình nhé!")