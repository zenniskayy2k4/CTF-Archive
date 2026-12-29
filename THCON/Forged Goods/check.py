from z3 import Solver, Int, Or, sat
import json
from pwn import *

def solve():
    host = '40.66.60.171'
    port = 4244
    
    print(f"[*] Đang kết nối tới {host}:{port}...")
    r = remote(host, port)
    
    # 1. Lấy Public Key T từ Option 1
    r.recvuntil(b'> ')
    r.sendline(b'1')
    r.recvuntil(b'T (8x8):\n')
    T_str = r.recvline().strip().decode()
    T = json.loads(T_str)
    
    print("[+] Đã trích xuất Public Key T thành công!")
    print("[*] Đang khởi chạy Z3 Solver để phân tích thừa số ma trận... (có thể mất vài giây)")
    
    # 2. Khởi tạo Z3 Solver
    solver = Solver()
    
    # Khai báo biến cho ma trận X (8x7) và Y (7x8)
    X = [[Int(f'X_{i}_{j}') for j in range(7)] for i in range(8)]
    Y = [[Int(f'Y_{i}_{j}') for j in range(8)] for i in range(7)]
    
    # Giới hạn giá trị của X và Y trong khoảng [0, 255]
    for i in range(8):
        for j in range(7):
            solver.add(X[i][j] >= 0, X[i][j] <= 255)
            
    for i in range(7):
        for j in range(8):
            solver.add(Y[i][j] >= 0, Y[i][j] <= 255)
            
    # Thêm các ràng buộc của phép nhân Min-Plus (Tropical Matrix Multiplication)
    for i in range(8):
        for j in range(8):
            # 1. Mọi X[i][k] + Y[k][j] đều phải >= T[i][j]
            for k in range(7):
                solver.add(X[i][k] + Y[k][j] >= T[i][j])
            
            # 2. Phải có ít nhất một k sao cho X[i][k] + Y[k][j] == T[i][j]
            solver.add(Or([X[i][k] + Y[k][j] == T[i][j] for k in range(7)]))
            
    # 3. Giải hệ phương trình
    if solver.check() == sat:
        print("[+] Z3 đã tìm ra Private Key hợp lệ!")
        m = solver.model()
        
        # Trích xuất kết quả từ model
        X_res = [[m[X[i][j]].as_long() for j in range(7)] for i in range(8)]
        Y_res = [[m[Y[i][j]].as_long() for j in range(8)] for i in range(7)]
        
        # Đóng gói thành JSON
        payload = json.dumps({"X": X_res, "Y": Y_res})
        
        # 4. Gửi Private Key lên Option 3
        r.recvuntil(b'> ')
        print("[*] Đang nộp Private Key cho server...")
        r.sendline(b'3')
        
        r.recvuntil(b'> ')
        r.sendline(payload.encode())
        
        # Nhận Flag
        response = r.recvall(timeout=2).decode()
        print("\n[!] SUCCESS! Phản hồi từ server:")
        print("-" * 40)
        # Lọc ra phần chứa THC{...} hoặc flag
        for line in response.split('\n'):
            if "THC{" in line or "flag" in line.lower():
                print(line)
        print("-" * 40)
        
    else:
        print("[-] Z3 không thể giải được (Unsatisfiable). Hãy thử chạy lại script!")

if __name__ == '__main__':
    context.log_level = 'error' # Tắt log rác của pwntools
    solve()