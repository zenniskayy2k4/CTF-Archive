from pwn import *
import collections

# Thiết lập kết nối
HOST = 'chall.ehax.in'
PORT = 31337

def solve():
    # Khởi tạo kết nối (bật debug nếu muốn xem data thô: context.log_level = 'debug')
    io = remote(HOST, PORT)

    for round_num in range(1, 6):
        print(f"\n=== Đang giải Round {round_num} ===")
        
        # 1. Parsing dữ liệu linh hoạt hơn
        io.recvuntil(f"ROUND {round_num}/5".encode())
        
        io.recvuntil(b"SIZE ")
        h, w = map(int, io.recvline().decode().split())
        
        io.recvuntil(b"START ")
        sr, sc = map(int, io.recvline().decode().split())
        
        io.recvuntil(b"LIMIT ")
        limit = int(io.recvline().decode().strip())

        print(f"Kích thước: {h}x{w}, Bắt đầu: ({sr}, {sc}), Giới hạn bước: {limit}")

        # Đọc và giải mã Grid
        grid = []
        for _ in range(h):
            hex_row = io.recvline().decode().strip()
            grid.append(list(bytes.fromhex(hex_row).decode()))

        # Tìm vị trí lửa và cổng
        fire_sources = [] # list of (r, c, speed)
        portals = collections.defaultdict(list)
        for r in range(h):
            for c in range(w):
                char = grid[r][c]
                if char in "123":
                    fire_sources.append((r, c, int(char)))
                elif char in "abcde":
                    portals[char].append((r, c))

        # 2. Tính toán thời điểm lửa lan tới từng ô (Fire Arrival Map)
        # Sử dụng Multi-source BFS cho từng loại lửa
        fire_arrival = [[float('inf')] * w for _ in range(h)]
        
        for fr, fc, speed in fire_sources:
            # BFS cho nguồn lửa này
            q_f = collections.deque([(fr, fc, 0)])
            visited_f = {(fr, fc)}
            fire_arrival[fr][fc] = min(fire_arrival[fr][fc], 0)
            
            while q_f:
                curr_r, curr_c, dist = q_f.popleft()
                for dr, dc in [(-1,0), (1,0), (0,-1), (0,1)]:
                    nr, nc = curr_r + dr, curr_c + dc
                    if 0 <= nr < h and 0 <= nc < w and grid[nr][nc] != '#':
                        arrival_t = (dist + 1) * speed
                        if (nr, nc) not in visited_f:
                            visited_f.add((nr, nc))
                            if arrival_t < fire_arrival[nr][nc]:
                                fire_arrival[nr][nc] = arrival_t
                            q_f.append((nr, nc, dist + 1))
                        else:
                            # Cập nhật nếu tìm thấy đường nhanh hơn từ cùng nguồn
                            if arrival_t < fire_arrival[nr][nc]:
                                fire_arrival[nr][nc] = arrival_t

        # 3. BFS tìm đường ngắn nhất cho người chơi
        # Trạng thái: (row, col, turn, path_string)
        q = collections.deque([(sr, sc, 0, "")])
        visited = {(sr, sc)}
        final_path = None

        while q:
            r, c, t, path = q.popleft()

            # Kiểm tra xem đã chạm biên chưa (Điều kiện thắng)
            if r == 0 or r == h-1 or c == 0 or c == w-1:
                final_path = path
                break

            if t >= limit:
                continue

            # Thử di chuyển 4 hướng
            for dr, dc, move in [(-1,0,'W'), (1,0,'S'), (0,-1,'A'), (0,1,'D')]:
                nr, nc = r + dr, c + dc
                nt = t + 1
                if 0 <= nr < h and 0 <= nc < w:
                    # Không đâm tường và phải đến TRƯỚC khi lửa tới
                    if grid[nr][nc] != '#' and (nr, nc, nt) not in visited:
                        if nt < fire_arrival[nr][nc]:
                            visited.add((nr, nc, nt))
                            q.append((nr, nc, nt, path + move))

            # Thử sử dụng Portal (nếu đang đứng trên ô portal)
            char = grid[r][c]
            if char in "abcde":
                p_pair = portals[char]
                if len(p_pair) == 2:
                    dest = p_pair[1] if p_pair[0] == (r, c) else p_pair[0]
                    nr, nc = dest
                    nt = t + 1 # Tốn 1 lượt để teleport
                    if (nr, nc, nt) not in visited and nt < fire_arrival[nr][nc]:
                        visited.add((nr, nc, nt))
                        q.append((nr, nc, nt, path + 'P'))

        if final_path:
            print(f"Path tìm được: {final_path}")
            io.sendlineafter(b"PATH>", final_path.encode())
        else:
            print("Không tìm thấy đường! Có thể do logic hoặc map không giải được.")
            break

    # Nhận flag sau khi xong 5 round
    io.interactive()

if __name__ == "__main__":
    solve()