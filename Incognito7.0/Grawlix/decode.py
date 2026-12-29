import socket
import time

def solve():
    host = '34.131.216.230'
    port = 1339
    MOD = 1000000007
    MASK = 0xFFFFF
    v = 550

    # Kết nối đến server
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((host, port))
    
    print("Đang đợi nhận stream (100MB)...")
    
    # Đọc phần header cho đến khi thấy [INCOMING STREAM]
    received = b""
    while b"[INCOMING STREAM]" not in received:
        chunk = s.recv(1024)
        if not chunk: break
        received += chunk
    
    print("Bắt đầu xử lý dữ liệu...")
    start_time = time.time()

    # Xử lý stream 100MB theo từng khối để tránh tràn RAM và đạt tốc độ cao
    try:
        while True:
            chunk = s.recv(65536) # Đọc mỗi lần 64KB
            if not chunk: break
            
            # Tối ưu hóa vòng lặp: Chỉ xử lý các ký tự có trong quy tắc
            for char in chunk:
                if char == 64: # @
                    v = (v + 101) % MOD
                elif char == 35: # #
                    v = (v * 3) % MOD
                elif char == 36: # $
                    v = v ^ 4242
                elif char == 37: # %
                    if v % 2 == 0:
                        v = (v // 2) % MOD
                    else:
                        v = (v * 3 + 1) % MOD
                elif char == 38: # &
                    v = (~v) & MASK
            
            # Nếu thấy server dừng gửi hoặc có dấu hiệu kết thúc (tùy bài CTF)
            # Ở đây ta dựa vào việc recv trả về rỗng hoặc timeout
            s.settimeout(2.0) 
    except socket.timeout:
        print("Đã nhận hết stream.")

    end_time = time.time()
    print(f"Tính toán xong trong: {end_time - start_time:.2f} giây")
    print(f"Giá trị V cuối cùng: {v}")

    # Gửi kết quả lại cho server
    print(f"Gửi giá trị: {v}")
    s.sendall(str(v).encode() + b"\n")
    
    # Nhận flag
    print("Đang nhận flag...")
    time.sleep(5) # Đợi 5 giây để server kịp gửi flag
    while True:
        try:
            s.settimeout(2.0)
            data = s.recv(4096).decode()
            if not data:
                break
            print(data, end="")
        except socket.timeout:
            break
    s.close()

if __name__ == "__main__":
    solve()