from pwn import *
import itertools
import copy

def toggle(board, r, c, N):
    """Đảo trạng thái của một ô và các ô lân cận trực tiếp."""
    for dr, dc in [(0, 0), (-1, 0), (1, 0), (0, -1), (0, 1)]:
        nr, nc = r + dr, c + dc
        # Chỉ đảo trạng thái nếu tọa độ hợp lệ (nằm trong lưới)
        if 0 <= nr < N and 0 <= nc < N:
            board[nr][nc] ^= 1

def solve_lights_out(initial_board, N):
    """Tìm chuỗi các thao tác bấm nút để tắt toàn bộ đèn."""
    # Thử tất cả 2^N tổ hợp bấm ở hàng đầu tiên
    for first_row_presses in itertools.product([0, 1], repeat=N):
        board = copy.deepcopy(initial_board)
        presses = []
        
        # 1. Bấm các nút ở hàng 0 theo tổ hợp đang thử nghiệm
        for c in range(N):
            if first_row_presses[c]:
                toggle(board, 0, c, N)
                presses.append((0, c))
                
        # 2. "Chasing the lights" - đuổi ánh sáng xuống các hàng dưới
        for r in range(1, N):
            for c in range(N):
                # Nếu đèn ở hàng ngay trên đang sáng, bắt buộc phải bấm nút này để tắt nó
                if board[r-1][c] == 1:
                    toggle(board, r, c, N)
                    presses.append((r, c))
                    
        # 3. Kiểm tra xem hàng cuối cùng đã tắt hết chưa
        if all(cell == 0 for cell in board[N-1]):
            return presses
            
    return None

def main():
    # Kết nối tới server
    io = remote('104.248.115.187', 9000)
    
    for chamber in range(20):
        # Đọc dữ liệu đến khi nhận được kích thước lưới
        io.recvuntil(b'GRID ')
        n_str = io.recvline().decode().strip()
        N = int(n_str)
        
        # Đọc trạng thái ban đầu của lưới (ma trận)
        board = []
        for _ in range(N):
            line = io.recvline().decode().strip()
            row = [int(x) for x in line.split()]
            board.append(row)
            
        io.recvuntil(b'AWAITING SOLUTION')
        
        log.info(f"Đang giải Chamber {chamber+1}/20 (Kích thước {N}x{N})...")
        presses = solve_lights_out(board, N)
        
        if presses is None:
            log.error("Không tìm thấy giải pháp hợp lệ!")
            break
            
        log.success(f"Tìm thấy giải pháp với {len(presses)} bước bấm.")
        
        # Gửi kết quả theo đúng định dạng yêu cầu của GLaDOS
        io.sendline(f"PRESSES {len(presses)}".encode())
        for r, c in presses:
            io.sendline(f"{r} {c}".encode())
            
    # Chuyển sang chế độ tương tác để nhận Flag khi qua 20 ải
    io.interactive()

if __name__ == '__main__':
    main()