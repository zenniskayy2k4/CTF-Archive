from pwn import *
import json

def solve():
    host = '51.103.57.72'
    port = 4243
    print(f"[*] Đang kết nối tới {host}:{port}...")
    r = remote(host, port)
    
    # 1. & 2. Lấy K và ct
    r.recvuntil(b'> ')
    r.sendline(b'1')
    r.recvuntil(b'K: ')
    K = json.loads(r.recvline().strip().decode())
    r.recvuntil(b'ct: ')
    ct = json.loads(r.recvline().strip().decode())
    
    N = len(K)
    
    # 3. Tính toán mảng ans giải mã (Tropical Algebra)
    ans = []
    for c in ct:
        block = []
        for j in range(N):
            xj = max(c[i] - K[i][j] for i in range(N))
            block.append(xj)
        ans.extend(block)
        
    # 4. Xác thực
    r.recvuntil(b'> ')
    r.sendline(b'2')
    r.recvuntil(b'key> ')
    r.sendline(json.dumps(ans).encode())
    
    # 5. Mở khóa Option 3
    r.recvuntil(b'> ')
    print("[+] Authenticate thành công! Chuẩn bị capture sóng RF...")
    r.sendline(b'3')
    
    # 6. Đọc thông báo chờ và gửi lệnh Enter
    header = r.recvuntil(b'stream.\n')
    print(f"[*] Server báo: {header.decode().strip()}")
    print("[*] Đang gửi phím Enter để bắt đầu tải 24MB dữ liệu...")
    r.sendline(b'') # Gửi phím Enter
    
    # 7. Hứng cục dữ liệu siêu to khổng lồ
    print("[*] Đang tải... (sẽ mất khoảng 10-30 giây tùy tốc độ mạng, vui lòng không tắt)")
    # Set timeout đủ dài để mạng kéo 24MB
    rf_data = r.recvall(timeout=15)
    
    # 8. Lưu file với phần mở rộng chuẩn của SDR (.cfile)
    filename = "capture.cfile"
    with open(filename, "wb") as f:
        f.write(rf_data)
        
    print(f"\n[!] SUCCESS! Đã tải xong và lưu {len(rf_data)} bytes vào file: {filename}")

if __name__ == '__main__':
    context.log_level = 'error' 
    solve()