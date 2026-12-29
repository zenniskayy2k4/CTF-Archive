import struct
import matplotlib.pyplot as plt

# Đọc file nhị phân
with open('drawing.nro', 'rb') as f:
    data = f.read()

# Dựa vào ảnh của bạn, mảng toạ độ nằm quanh vùng 0x290000. 
# Ta sẽ quét nguyên một vùng rộng, từ 0x280000 đến 0x2B0000
start_offset = 0x280000
end_offset = 0x2B0000 

floats = []
# Đọc từng 4 byte liên tục trong vùng nhớ này
for i in range(start_offset, end_offset, 4):
    chunk = data[i:i+4]
    if len(chunk) < 4: break
    
    try:
        # Giải mã float 32-bit (Little Endian)
        val = struct.unpack('<f', chunk)[0]
        floats.append(val)
    except:
        floats.append(0.0) # Nếu lỗi thì gán tạm là 0

X = []
Y = []

# Mấu chốt ở đây: Cấu trúc của 1 đỉnh (Vertex)
# Thông thường OpenGL vẽ điểm theo cụm: 
# - Nếu mảng chỉ có toạ độ 2D: [X, Y, X, Y...] (Bước nhảy stride = 2)
# - Nếu mảng có toạ độ 3D: [X, Y, Z, X, Y, Z...] (Stride = 3)
# - Nếu mảng có thêm màu hoặc UV: [X, Y, U, V...] (Stride = 4 hoặc 5)
stride = 2 # Nếu ảnh xuất ra bị méo hoặc quá nhiễu, hãy thử đổi số này thành 3 hoặc 4!

for i in range(0, len(floats) - stride, stride):
    x = floats[i]
    y = floats[i+1] # Y thường nằm ngay sau X
    
    # Lọc nhiễu: Chỉ lấy các toạ độ nằm trong không gian hẹp (VD: -500 đến 500)
    # Các số rác thường sinh ra float cực lớn như 10^15 hoặc cực nhỏ
    if -500.0 < x < 500.0 and -500.0 < y < 500.0:
        X.append(x)
        Y.append(y)

# Bắt đầu vẽ
plt.figure(figsize=(18, 6))
# Dùng alpha=0.3 để làm mờ điểm rác. Các điểm của Flag đè lên nhau sẽ tự động đậm lên!
plt.scatter(X, Y, s=2, color='darkred', alpha=0.3) 

plt.gca().invert_yaxis() # Lật trục Y vì tọa độ màn hình thường ngược với tọa độ toán học
plt.axis('equal') # Giữ đúng tỷ lệ để chữ không bị bóp méo
plt.title("Trích xuất Toạ độ từ 0x280000 -> 0x2B0000")
plt.grid(True, linestyle='--', alpha=0.5)
plt.show()