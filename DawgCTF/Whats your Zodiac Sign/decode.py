ciphertext = """
E,F,T,S,O,A,U,T,E,R,A,T,U,N,A,B,R
E,A,L,S,E,S,H,N,S,P,W,O,S,N,O,O,D
N,A,V,E,C,E,E,O,E,E,Y,Y,O,F,A,A,Y
H,K,O,S,L,Y,I,H,R,R,H,H,A,R,R,D,S
R,Y,T,O,I,I,O,E,N,T,T,C,T,T,M,C,P
N,R,A,A,S,O,T,H,S,N,O,M,S,A,F,T,U
I,O,I,U,W,D,S,T,A,T,O,O,R,O,E,L,O
E,E,M,Y,S,O,E,O,E,Y,T,T,T,Y,H,R,H
F,T,T,M,B,O,S,Y,R,W,L,L,P,U,S,T,C
F,Y,H,S,P,A,A,E,S,E,N,L,I,K,S,U,O
S,O,I,T,T,A,Y,R,D,R,E,T,A,K,C,C,F
N,O,E,R,F,R,Z,W,R,G,E,E,T,F,M,E,O
H,N,A,S,H,O,K,U,D,M,C,O,L,H,U,I,A
F,D,R,I,R,T,T,H,O,O,E,A,T,T,I,W,N
M,I,Y,E,O,F,E,D,W,O,F,L,R,A,P,A,E
Y,M,O,M,L,L,B,C,N,E,E,R,T,E,L,G,H
O,T,R,E,R,N,N,L,O,S,A,R,M,E,T,E,A
R,C,T,M,C,H,F,E,O,I,T,I,S,T,A,L,I
T,O,R,I,O,N,A,S,W,A,R,E,E,H,T,E,N
I,N,T,Y,E,T,E,E,N,S,I,X,N,I,N,N,I
"""

# 1. Tiền xử lý dữ liệu đầu vào thành lưới 2D (17 cột)
grid = [line.strip().split(',') for line in ciphertext.strip().split('\n')]

# 2. Hàm giải mã theo quy tắc đọc chéo của Z340
def decode_block(grid, start_row, height, width=17):
    text = ""
    r, c = 0, 0
    for _ in range(height * width):
        text += grid[start_row + r][c]
        # Di chuyển xuống 1 hàng, sang phải 2 cột (Wrap around nếu vượt quá lề phải)
        r = (r + 1) % height
        c = (c + 2) % width
    return text

# 3. Phân tách và giải mã 3 khối theo cấu trúc Z340
# Khối 2: 9 hàng (từ hàng 9 đến 17) - chứa phần đầu của văn bản
block2_raw = decode_block(grid, 9, 9)
block2_decoded = block2_raw[::-1] # Đảo ngược chuỗi

# Khối 1: 9 hàng (từ hàng 0 đến 8) - chứa phần tiếp theo
block1_raw = decode_block(grid, 0, 9)
block1_decoded = block1_raw[::-1]

# Khối 3: 2 hàng cuối cùng (18 và 19) - đọc thẳng theo từng hàng
block3_raw = "".join(grid[18]) + " " + "".join(grid[19])

# 4. In kết quả
print("--- PHẦN 1 (Từ Khối 2) ---")
print(block2_decoded)
print("\n--- PHẦN 2 (Từ Khối 1) ---")
print(block1_decoded)
print("\n--- PHẦN 3 (Từ Khối 3) ---")
print(block3_raw)