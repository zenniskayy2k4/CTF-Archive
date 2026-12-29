import socket
import sys

HOST = "4.178.152.74"
PORT = 9000

def send_prefixed(sock: socket.socket, data: bytes) -> None:
    sock.sendall(len(data).to_bytes(4, "big") + data)

def recv_prefixed(sock: socket.socket) -> bytes:
    length_bytes = _recv_exact(sock, 4)
    if not length_bytes: return b""
    length = int.from_bytes(length_bytes, "big")
    return _recv_exact(sock, length)

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk: break
        buf += chunk
    return buf

def solve():
    print("[*] Đang khởi chạy tấn công CBC Bit-Flipping...")
    print("[*] Quét các tổ hợp (Guess ID và Action). Vui lòng đợi trong giây lát...\n")
    
    # Thử ID từ 40 đến 48, Action từ 2 đến 4
    for guess_id in range(40, 49):
        for guess_action in [2, 3, 4]:
            sys.stdout.write(f"\r[*] Đang thử - ID gốc của P1: {guess_id}, Action gốc: {guess_action}   ")
            sys.stdout.flush()
            
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    # Giảm timeout để script chạy nhanh hơn
                    sock.settimeout(1.5)
                    sock.connect((HOST, PORT))
                    
                    payload = bytearray(recv_prefixed(sock))
                    
                    if len(payload) < 36:
                        continue # Payload quá ngắn (không đủ 2 block), bỏ qua
                        
                    # Lỗ hổng CBC: Tác động vào C_0 (byte 4-19) để lật bit P_1
                    
                    # 1. Đổi ID của P_1 từ guess_id thành 0 (Giả mạo Top Officials)
                    # ID nằm ở offset 0-1 của P_1, tương ứng byte 4-5 của Payload
                    payload[4] ^= (guess_id >> 8)  
                    payload[5] ^= (guess_id & 0xFF)
                    
                    # 2. Đổi Action của P_1 từ guess_action thành 1 (Self-destruction)
                    # Action nằm ở offset 4 của P_1, tương ứng byte 8 của Payload
                    payload[8] ^= guess_action ^ 1
                    
                    # Gửi payload đã bị đầu độc
                    send_prefixed(sock, payload)
                    
                    response = ""
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk: break
                        response += chunk.decode('utf-8', errors='ignore')
                        
                    # Kiểm tra xem bầy drone đã nổ tung chưa
                    if "THC{" in response or "flag" in response.lower():
                        print(f"\n\n[!] BINGO! Đã tìm thấy cấu hình kích nổ thành công!")
                        print("-" * 50)
                        print(response.strip())
                        return
                        
            except Exception as e:
                continue
                
    print("\n\n[-] Quét hoàn tất nhưng không tìm thấy flag. Có thể server đã reset dải ID, hãy thử tăng range.")

if __name__ == "__main__":
    solve()