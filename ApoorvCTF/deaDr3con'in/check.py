import struct
import matplotlib.pyplot as plt
import numpy as np

def solve_cnc_integer_mode():
    filename = 'controller_fw.bin'
    
    try:
        with open(filename, 'rb') as f:
            content = f.read()
    except FileNotFoundError:
        print(f"Không tìm thấy file {filename}")
        return

    print(f"File size: {len(content)} bytes")
    print("Đang thử giải mã theo dạng SỐ NGUYÊN (INT32)...")

    # 1. Chuyển toàn bộ file thành mảng số nguyên 32-bit (Little Endian)
    # Ký hiệu '<i' nghĩa là Little Endian Signed Integer
    # Chúng ta cắt bớt phần đuôi thừa để chia hết cho 4
    count = len(content) // 4
    integers = struct.unpack(f'<{count}i', content[:count*4])

    x_list = []
    y_list = []

    # 2. Quét qua mảng số nguyên để tìm cặp (X, Y)
    # Thử bước nhảy 2 (tức là đọc [Int1, Int2] làm [X, Y])
    for i in range(len(integers) - 1):
        val_1 = integers[i]
        val_2 = integers[i+1]

        # ĐIỀU KIỆN LỌC QUAN TRỌNG CHO INT32:
        # Tọa độ máy CNC (steps) thường nằm trong khoảng vài nghìn đến vài chục nghìn.
        # Nếu lớn hơn 100,000 thường là rác (địa chỉ bộ nhớ hoặc mã lệnh).
        # Nếu bằng 0 thì bỏ qua để tránh nhiễu tại gốc tọa độ.
        limit = 50000 # Giới hạn biên độ (tùy chỉnh nếu hình bị cắt)
        
        if (abs(val_1) < limit and abs(val_2) < limit):
            if (abs(val_1) > 10 or abs(val_2) > 10): # Bỏ qua điểm (0,0)
                x_list.append(val_1)
                y_list.append(val_2)

    print(f"Tìm thấy {len(x_list)} điểm tiềm năng.")

    if not x_list:
        print("Không tìm thấy dữ liệu Int32 hợp lý. Hãy thử lại với Int16.")
        return

    # 3. Vẽ hình
    plt.figure(figsize=(15, 6))
    plt.scatter(x_list, y_list, s=0.5, c='blue') # Dot size siêu nhỏ để nét mảnh
    plt.title("CNC Flag Recovery (Int32 Decode)")
    plt.axis('equal')
    plt.grid(True, linestyle=':', alpha=0.3)
    
    # Mẹo: Flag thường bị lộn ngược trục Y trong CNC
    plt.gca().invert_yaxis() 
    
    plt.show()

solve_cnc_integer_mode()