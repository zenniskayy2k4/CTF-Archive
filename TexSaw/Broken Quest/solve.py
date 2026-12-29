from pwn import *
from collections import deque

# --- BƯỚC 1: GIẢI LOGIC BẰNG BFS ---
def get_path():
    # Mục tiêu lấy từ code Ghidra: local_38 -> local_1c
    target = (2, 6, -4, 6, 0, 4, -3, 1)
    start = (0, 0, 0, 0, 0, 0, 0, 0)
    
    queue = deque([(start, [])])
    visited = {start}

    print("[*] Đang tìm chuỗi phím tối ưu...")

    while queue:
        curr, path = queue.popleft()
        
        if curr == target:
            print(f"[+] Đã tìm thấy chuỗi lệnh: {path}")
            return path
        
        # Mô phỏng các hàm từ Ghidra dump
        # Lưu ý: Các phép toán trên số nguyên 32-bit
        def to_int32(n):
            return (n + 0x80000000) % 0x100000000 - 0x80000000

        # Op 2: Rotate
        v = list(curr)
        last = v[7]
        for i in range(6, -1, -1): v[i+1] = v[i]
        v[0] = last
        op2 = tuple(v)

        # Op 3: Increment
        v = list(curr)
        v[0] = to_int32(v[0] + 1)
        v[4] = to_int32(v[4] + 1)
        op3 = tuple(v)

        # Op 4: Add/Sub
        v = list(curr)
        v[0] = to_int32(v[0] + 3)
        v[3] = to_int32(v[3] - 2)
        op4 = tuple(v)

        # Op 5: Modulo
        v = list(curr)
        v[0] = int(v[0] / 5) # C-style division
        v[6] = v[6] % 5
        op5 = tuple(v)

        # Op 6: Swap
        v = list(curr)
        v[0], v[5] = v[5], v[0]
        op6 = tuple(v)

        # Op 7: Bitshift
        v = list(curr)
        v[1] = to_int32(v[1] * 2)
        v[7] = v[7] >> 1
        op7 = tuple(v)

        # Op 8: Flip Sign
        v = list(curr)
        v[0] = to_int32(-v[0])
        v[2] = to_int32(-v[2])
        op8 = tuple(v)

        # Thử tất cả các nhánh
        for next_s, code in [(op2, 2), (op3, 3), (op4, 4), (op5, 5), (op6, 6), (op7, 7), (op8, 8)]:
            if next_s not in visited:
                visited.add(next_s)
                queue.append((next_s, path + [code]))

    return None

# --- BƯỚC 2: TỰ ĐỘNG GỬI LỆNH ĐỂ LẤY FLAG ---
def pwn_it(path):
    # Khởi tạo tiến trình
    p = process('./brokenquest') # Đảm bảo file binary cùng thư mục

    # Bấm các phím đã tìm được
    for cmd in path:
        p.sendlineafter(b':', str(cmd).encode())
    
    # Bước cuối: Chọn 0 để Turn in Quest
    p.sendlineafter(b':', b'0')
    
    # Đọc kết quả cuối cùng
    output = p.recvall().decode()
    print("\n" + "="*30)
    print(output)
    print("="*30)

if __name__ == "__main__":
    solution = get_path()
    if solution:
        pwn_it(solution)
    else:
        print("[-] Không tìm thấy đường đi!")