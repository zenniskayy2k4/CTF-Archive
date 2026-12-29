import re
import matplotlib.pyplot as plt

# Đọc dữ liệu từ file
with open('passwords.txt', 'r') as f:
    data = f.read()

print("Đang xử lý tín hiệu I/Q...")

# 1. Trích xuất toàn bộ chữ cái in hoa (lọc bỏ các chuỗi 25 ký tự thừa)
text = "".join([c for c in data if c.isupper()])

# 2. Tạo tọa độ X (In-phase) và Y (Quadrature) từ các cặp chữ cái
x = []
y = []
for i in range(0, len(text) - 1, 2):
    # Trừ đi mã ASCII của 'A' để ra giá trị tọa độ từ 0 đến 25
    x.append(ord(text[i]) - ord('A'))
    y.append(ord(text[i+1]) - ord('A'))

# 3. Vẽ biểu đồ chòm sao (Scatter plot)
plt.figure(figsize=(15, 8)) # Kích thước ảnh dài để chứa đủ chữ
plt.scatter(x, y, s=0.5, alpha=0.5, c='black') # s=0.5 là kích thước chấm nét vẽ
plt.title("I/Q Constellation Diagram - Hidden Signal")
plt.xlabel("I (In-phase)")
plt.ylabel("Q (Quadrature)")

# Đảo ngược trục Y vì tọa độ ảnh thường có trục Y hướng xuống
plt.gca().invert_yaxis() 

# Lưu ra ảnh với độ phân giải cao
plt.savefig('constellation.png', dpi=300)
print("[+] Đã vẽ xong! Hãy mở file 'constellation.png' lên để tìm Flag.")

# Thông tin thêm về các chuỗi mật khẩu
blocks = re.split(r'[a-z0-9_]{25}', data)
print(f"[i] Thông tin phụ: Tìm thấy {len(blocks)-1} chuỗi 25 ký tự đóng vai trò làm vách ngăn nhiễu.")