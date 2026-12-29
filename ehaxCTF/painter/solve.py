import matplotlib.pyplot as plt
import struct

x_coords = []
y_coords = []

# Tọa độ khởi tạo ban đầu
cur_x = 0
cur_y = 0

with open('data.txt', 'r') as f:
    for line in f:
        line = line.strip()
        if not line: continue
        
        # Chuyển hex string thành bytes
        data = bytes.fromhex(line)
        
        if len(data) >= 6:
            # Byte 1: Trạng thái (nút bấm)
            status = data[1]
            
            # Byte 2-3 là dx, Byte 4-5 là dy (Số nguyên có dấu 16-bit, Little Endian)
            # Dùng struct.unpack để đọc số âm chính xác
            dx = struct.unpack('<h', data[2:4])[0]
            dy = struct.unpack('<h', data[4:6])[0]
            
            # Cộng dồn tọa độ
            cur_x += dx
            cur_y += dy
            
            # Chỉ lưu lại các điểm khi 'bút' đang nhấn xuống (status > 0)
            if status > 0:
                x_coords.append(cur_x)
                # Đảo ngược trục Y vì trong máy tính trục Y hướng xuống dưới
                y_coords.append(-cur_y)

# Vẽ hình
plt.figure(figsize=(12, 6))
plt.plot(x_coords, y_coords, 'b.', markersize=2) # Vẽ dạng điểm để dễ nhìn chữ
plt.axis('equal')
plt.title("Recovered Drawing from USB Data")
plt.show()