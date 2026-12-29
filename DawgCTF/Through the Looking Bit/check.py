import socket

def reverse_bits(n):
    return int('{:08b}'.format(n)[::-1], 2)

def solve():
    host = "mirror.cs.vt.edu"
    port = 873
    
    print(f"[*] Đang kết nối tới {host}...")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect((host, port))
    
    # 1. Nhận banner phiên bản từ server (Dữ liệu này bình thường)
    ver = s.recv(1024)
    print(f"[*] Server version: {ver.decode().strip()}")
    
    # 2. Gửi lại chính banner đó để hoàn tất bắt tay (Handshake)
    s.send(ver)
    
    # 3. Nhận dữ liệu tiếp theo - Đây chính là MOTD/Greeting (Flag nằm ở đây)
    print("[+] Đang nhận Flag (đang soi gương bit lại)...")
    print("-" * 50)
    
    try:
        while True:
            data = s.recv(4096)
            if not data:
                break
            # Đảo ngược bit từng byte để đọc Flag
            decoded = "".join(chr(reverse_bits(b)) for b in data)
            print(decoded, end='', flush=True)
    except Exception:
        pass
    
    print("\n" + "-" * 50)
    s.close()

if __name__ == "__main__":
    solve()