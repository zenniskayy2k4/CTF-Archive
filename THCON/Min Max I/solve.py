from pwn import *
import json

def solve():
    # 1. Kết nối tới server
    host = '51.103.57.72'
    port = 4243
    print(f"[*] Đang kết nối tới {host}:{port}...")
    r = remote(host, port)
    
    # 2. Đợi menu xuất hiện và chọn '1' (status)
    r.recvuntil(b'> ')
    print("[*] Đang gửi yêu cầu lấy thông tin (status)...")
    r.sendline(b'1')
    
    # 3. Trích xuất ma trận K
    r.recvuntil(b'K: ')
    K_str = r.recvline().strip().decode()
    K = json.loads(K_str)
    
    # 4. Trích xuất mảng ct
    r.recvuntil(b'ct: ')
    ct_str = r.recvline().strip().decode()
    ct = json.loads(ct_str)
    
    N = len(K)
    print("[+] Lấy được K và ct thành công!")
    
    # 5. Tính toán mảng ans dựa trên Tropical Algebra (Min-Plus Semiring)
    ans = []
    for c in ct:
        block = []
        for j in range(N):
            # Tính xj = max(ci - K[i][j]) với mọi i
            xj = max(c[i] - K[i][j] for i in range(N))
            block.append(xj)
        ans.extend(block)
        
    print(f"[*] Payload đã tính toán: {ans}")
    
    # 6. Đợi menu xuất hiện lại và chọn '2' (decrypt)
    r.recvuntil(b'> ')
    print("[*] Đang gửi yêu cầu nhập key (decrypt)...")
    r.sendline(b'2')
    
    # 7. Đợi dấu nhắc 'key> ' và ném payload vào
    r.recvuntil(b'key> ')
    print("[*] Đang gửi payload giải mã...")
    r.sendline(json.dumps(ans).encode())
    
    # 8. Nhận và in kết quả (Flag)
    print("\n[!] SUCCESS! Phản hồi từ server:")
    print("-----------------------------------")
    # recvall() sẽ nhận toàn bộ text cho đến khi server đóng kết nối
    response = r.recvall(timeout=3).decode() 
    print(response.strip())

if __name__ == '__main__':
    # Tắt log rác của pwntools để terminal sạch sẽ hơn
    context.log_level = 'error' 
    solve()