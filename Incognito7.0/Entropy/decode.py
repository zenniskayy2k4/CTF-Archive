import re
from pwn import *
from collections import deque

HOST = '34.131.216.230'
PORT = 1340

def is_bright(code):
    """ 
    Hàm phân biệt TƯỜNG và ĐƯỜNG ĐI dựa trên độ sáng của mã màu 256 ANSI.
    Đường đi (Sáng) -> True | Tường (Tối) -> False 
    """
    if code >= 232:
        # Dải màu Grayscale (232 là đen, 255 là trắng)
        return (code - 232) >= 10
    else:
        # Dải màu RGB 6x6x6
        c = code - 16
        r = c // 36
        g = (c % 36) // 6
        b = c % 6
        # Tổng giá trị RGB > 6 là màu sáng (Đường)
        return (r + g + b) >= 6

def get_moves(grid, start, goal):
    """ BFS tìm đường đi ngắn nhất chỉ qua các ô Sáng (True) """
    if not start or not goal: return None
    queue = deque([(start, "")])
    visited = {start}
    rows = len(grid)
    
    while queue:
        (r, c), path = queue.popleft()
        if (r, c) == goal:
            return path
        
        for dr, dc, move in[(-1, 0, 'w'), (1, 0, 's'), (0, -1, 'a'), (0, 1, 'd')]:
            nr, nc = r + dr, c + dc
            if 0 <= nr < rows and 0 <= nc < len(grid[nr]):
                # Chỉ đi vào ô True (Sáng)
                if grid[nr][nc] and (nr, nc) not in visited:
                    visited.add((nr, nc))
                    queue.append(((nr, nc), path + move))
    return None

def parse_map(lines):
    grid =[]
    player_pos = None
    goal_pos = None
    
    for r_idx, line in enumerate(lines):
        chars = []
        walkable =[]
        current_walkable = False
        
        # Tách dòng để xử lý mã màu ANSI
        parts = re.split(r'(\x1b\[[0-9;]*m)', line)
        for part in parts:
            if part.startswith('\x1b['):
                # Reset màu -> Không phải đường
                if part in ['\x1b[0m', '\x1b[m']:
                    current_walkable = False
                else:
                    # Lấy mã màu nền (48;5;Xm)
                    m = re.search(r'48;5;(\d+)m', part)
                    if m:
                        code = int(m.group(1))
                        current_walkable = is_bright(code)
            else:
                for c in part:
                    chars.append(c)
                    walkable.append(current_walkable)
                    
        row_logic =[]
        for i in range(0, len(chars)-1, 2):
            tile = chars[i] + chars[i+1]
            is_path = walkable[i]
            
            # Force walkability cho Nhân vật và Đích
            if tile == '><':
                player_pos = (r_idx, i // 2)
                is_path = True
            elif tile == '▓▓':
                goal_pos = (r_idx, i // 2)
                is_path = True
                
            row_logic.append(is_path)
            
        if row_logic:
            grid.append(row_logic)
            
    return grid, player_pos, goal_pos

def solve():
    io = remote(HOST, PORT)
    current_level_hash = None
    reading_map = False
    map_lines = []
    
    print("[+] Đang kết nối và chờ Server...")
    while True:
        try:
            raw_bytes = io.recvline(timeout=2)
            if not raw_bytes:
                continue
                
            line = raw_bytes.decode('utf-8', 'ignore').strip()
            
            # Bắt FLAG!
            if "IIITL{" in line:
                print(f"\nFLAG: {re.search(r'IIITL\{.*?\}', line).group()}")
                break
                
            # Đánh dấu bắt đầu của Map
            if "Q: Quit" in line:
                reading_map = True
                map_lines =[]
                io.recvline(timeout=1) # Bỏ qua dòng trống ngay dưới Q: Quit
                continue
                
            # Đang trong quá trình đọc Map
            if reading_map:
                if "[ SYS-NET ]" in line or "WARNING:" in line or "IIITL{" in line:
                    # Gặp Header của Frame tiếp theo -> Kết thúc đọc Map hiện tại
                    reading_map = False
                    
                    if len(map_lines) >= 10:
                        grid, p, t = parse_map(map_lines)
                        if p and t:
                            # Băm cái lưới (Boolean 0/1) để nhận diện Level
                            level_hash = hash(tuple(tuple(row) for row in grid))
                            
                            if level_hash != current_level_hash:
                                print(f"[*] Level Mới! Bắt đầu: {p} -> Đích: {t}")
                                path = get_moves(grid, p, t)
                                if path:
                                    print(f"[+] Tìm thấy mê cung! Dài {len(path)} bước. Đang lướt tới đích...")
                                    io.send(path.encode()) # Gửi lệnh lập tức
                                    current_level_hash = level_hash # Lưu lại hash để không tính lại
                                else:
                                    print("[-] BFS không tìm được đường, chờ Frame sau...")
                                    
                    # Trả lại quyền xử lý nếu dòng chặn map chứa Flag
                    if "IIITL{" in line:
                        print(f"\n🎉 FLAG: {re.search(r'IIITL\{.*?\}', line).group()}")
                        break
                    continue
                
                # Chỉ lấy các dòng thực sự là Map (bỏ qua ANSI thì độ dài > 10)
                stripped = re.sub(r'\x1b\[.*?m', '', line)
                if len(stripped) >= 10:
                    map_lines.append(line)
                    
        except EOFError:
            print("[!] Mất kết nối từ Server. Nếu chưa ra Flag, hãy chạy lại!")
            break
        except Exception as e:
            print(f"[!] Error: {e}")
            break

if __name__ == "__main__":
    solve()