import collections
import os

# 1. Trích xuất mảng DAT_00102020 từ file Binary (thường nằm ở offset 0x2020)
# Lưu ý: Thay đổi tên file 'pathfinder' thành tên file bài của bạn
BINARY_PATH = 'pathfinder'
dat_00102020 = [0] * 100

if os.path.exists(BINARY_PATH):
    with open(BINARY_PATH, 'rb') as f:
        # Trong PIE 64-bit ELF, offset thường tương đương RVA ở các vùng data nhỏ
        f.seek(0x2020) 
        dat_00102020 = list(f.read(100))
else:
    print(f"[-] Không tìm thấy file '{BINARY_PATH}'. Đang dùng mảng 0 dự phòng (có thể sai lệch).")

# 2. Sinh lưới mê cung từ thuật toán FUN_001011c9
maze =[]
for i in range(100):
    val1 = dat_00102020[i]
    part1 = (i << 3)
    part2 = (i * 31 + 17)
    # Tương đương logic: param_1 << 3 ^ param_1 * 0x1f + 0x11 ^ 0xffffffa5
    val2 = (part1 ^ part2 ^ 0xa5) & 0xff
    maze.append(val1 ^ val2)

def get_cell(y, x):
    if x < 0 or x > 9 or y < 0 or y > 9:
        return 0
    return maze[y * 10 + x]

# 3. Hàm kiểm tra mã Hash (MurmurHash3 finalizer custom)
def calc_hash(path_bytes):
    c = 0xdeadbeef
    for b in path_bytes:
        c ^= b
        c = ((c << 13) & 0xffffffff) | (c >> 19)
        c = (c * 0x45d9f3b) & 0xffffffff
    
    uVar1 = (c ^ (c >> 16))
    uVar1 = (uVar1 * 0x85ebca6b) & 0xffffffff
    return uVar1 ^ (uVar1 >> 13)

# 4. Định nghĩa các hướng đi dựa trên bitmask C
# Mask 1, 2 = (char * 107) ^ val1/val2 ^ 0x3c
moves = {
    b'N': (0, -1, 4, 1),
    b'S': (0,  1, 1, 4),
    b'E': (1,  0, 2, 8),
    b'W': (-1, 0, 8, 2)
}

# 5. Duyệt BFS tìm đường đi
print("[*] Đang dò đường trong mê cung...")
queue = collections.deque()
# Format: (y, x, path_hiện_tại, tập_các_ô_đã_đi_qua)
queue.append((0, 0, b"", set([(0, 0)])))

target_hash = 0x86ba520c
found_flag = False

while queue:
    y, x, path, visited = queue.popleft()
    
    # Nếu đến đích (9,9)
    if y == 9 and x == 9:
        if calc_hash(path) == target_hash:
            # 6. Format Flag theo RLE (FUN_00101602)
            path_str = path.decode()
            res = ""
            i = 0
            while i < len(path_str):
                count = 1
                while i + 1 < len(path_str) and path_str[i] == path_str[i+1]:
                    count += 1
                    i += 1
                if count >= 2:
                    res += f"{count}{path_str[i]}"
                else:
                    res += path_str[i]
                i += 1
                
            print(f"[+] Tìm thấy con đường thoả mãn Hash!")
            print(f"[+] FLAG: EHAX{{{res}}}")
            found_flag = True
            break
        continue
        
    curr_cell = get_cell(y, x)
    
    for move_char, (dx, dy, m1, m2) in moves.items():
        ny, nx = y + dy, x + dx
        if 0 <= ny <= 9 and 0 <= nx <= 9:
            if (ny, nx) not in visited:
                next_cell = get_cell(ny, nx)
                # Chỉ cần một trong hai ô không bị bịt tường là đi qua được (Funky ways)
                if (next_cell & m2) != 0 or (curr_cell & m1) != 0:
                    new_visited = visited.copy()
                    new_visited.add((ny, nx))
                    queue.append((ny, nx, path + move_char, new_visited))

if not found_flag:
    print("[-] Không tìm thấy đường đi, vui lòng kiểm tra lại cấu trúc Binary Offset!")