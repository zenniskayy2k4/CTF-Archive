from pwn import *
import collections

# Thuật toán BFS để tìm đường ngắn nhất trong mê cung
def solve_maze(maze):
    start = None
    end = None
    rows = len(maze)
    cols = len(maze[0])
    
    # Tìm tọa độ của X (Bắt đầu) và E (Kết thúc)
    for r in range(rows):
        for c in range(cols):
            if maze[r][c] == 'X':
                start = (r, c)
            elif maze[r][c] == 'E':
                end = (r, c)
                
    if not start or not end:
        return ""
        
    # Queue lưu trữ: (row, col, chuỗi_đường_đi)
    queue = collections.deque([(start[0], start[1], "")])
    visited = set()
    visited.add(start)
    
    # Quy tắc di chuyển: W=Lên, S=Xuống, A=Trái, D=Phải
    directions = {
        'W': (-1, 0),
        'S': (1, 0),
        'A': (0, -1),
        'D': (0, 1)
    }
    
    while queue:
        r, c, path = queue.popleft()
        
        # Nếu đã đến E thì trả về chuỗi đường đi
        if (r, c) == end:
            return path
            
        for move, (dr, dc) in directions.items():
            nr, nc = r + dr, c + dc
            # Kiểm tra xem bước đi có hợp lệ và không đâm vào tường '#'
            if 0 <= nr < rows and 0 <= nc < cols:
                if maze[nr][nc] != '#' and (nr, nc) not in visited:
                    visited.add((nr, nc))
                    queue.append((nr, nc, path + move))
                    
    return "" # Không tìm thấy đường

def main():
    # Thay đổi IP và Port tương ứng với server của bài CTF
    HOST = '10.42.77.10'
    PORT = 9998
    
    # Kết nối tới server
    io = remote(HOST, PORT)
    
    # Đợi thông báo và gửi phím Enter để bắt đầu
    io.recvuntil(b'Press Enter to start...')
    io.sendline(b'')
    
    for level in range(20):
        log.info(f"Đang giải Level {level + 1}/20...")
        
        # Đọc dữ liệu từ server cho tới khi xuất hiện chữ "Move(s):"
        prompt = io.recvuntil(b'Move(s):').decode()
        
        # Tách các dòng ra để lấy ma trận mê cung
        lines = prompt.split('\n')
        maze_lines =[]
        
        # Do server có thể gửi nhiều bản đồ (nếu bị timeout nhỏ), ta lấy block '#' cuối cùng
        for line in reversed(lines):
            line = line.strip('\r\n') # Xóa ký tự xuống dòng
            if line.startswith('#'):
                maze_lines.append(line)
            elif maze_lines:
                # Đã lấy xong block mê cung cuối cùng
                break
                
        # Lật ngược lại cho đúng thứ tự (từ trên xuống dưới)
        maze_lines = maze_lines[::-1] 
        
        # Tìm đường đi bằng BFS
        path = solve_maze(maze_lines)
        log.success(f"Path: {path}")
        
        # Gửi chuỗi lên server
        io.sendline(path.encode())
        
    # Chuyển qua chế độ tương tác (nhận flag) sau khi qua 20 level
    log.success("Đã hoàn thành 20 level! Chờ nhận flag...")
    io.interactive()

if __name__ == '__main__':
    main()