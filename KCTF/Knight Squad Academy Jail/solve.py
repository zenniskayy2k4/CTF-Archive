from pwn import *
import time

HOST = '66.228.49.41'
PORT = 41567

# Biến toàn cục để giữ kết nối
p = None

def connect():
    """Hàm kết nối tới server, có thử lại nếu lỗi"""
    global p
    while True:
        try:
            if p: p.close()
            print(f"[*] Đang kết nối lại tới {HOST}:{PORT}...")
            p = remote(HOST, PORT, level='error')
            p.recvuntil(b'> ')
            return
        except Exception as e:
            print(f"[!] Lỗi kết nối: {e}. Thử lại sau 2s...")
            time.sleep(2)

def query_oracle(index, value):
    """Gửi query Q(i, x) và xử lý việc mất kết nối"""
    global p
    payload = f"Q({index}, {value})"
    
    while True:
        try:
            # Gửi lệnh
            p.sendline(payload.encode())
            
            # Đọc phản hồi
            response = p.recvline().decode(errors='ignore').strip()
            
            # Đọc dọn dẹp dấu nhắc '> ' cho lần sau
            # Nếu server chết ở bước này thì sẽ nhảy vào except
            p.recvuntil(b'> ')
            
            if response == "":
                raise EOFError("Server trả về rỗng")
                
            return int(response)
            
        except (EOFError, Exception) as e:
            # Nếu có bất kỳ lỗi gì (ngắt kết nối), connect lại và gửi lại lệnh cũ
            # print(f"[!] Mất kết nối khi thử {payload}. Reconnecting...")
            connect()

def solve():
    global p
    connect() # Kết nối lần đầu
    
    flag = ""
    flag_length = 28 # Lấy từ hàm L trước đó
    
    print(f"[*] Bắt đầu dò Flag ({flag_length} ký tự) bằng Binary Search...")
    
    for i in range(flag_length):
        # Phạm vi ký tự in được (ASCII 32 đến 126)
        low = 32
        high = 126
        char_found = False
        
        while low <= high:
            mid = (low + high) // 2
            
            # Gọi hàm Q để so sánh
            result = query_oracle(i, mid)
            
            if result == 0:
                # Đã tìm thấy!
                char = chr(mid)
                flag += char
                print(f"[+] Found [{i}]: {char} \t| Flag hiện tại: {flag}")
                char_found = True
                break
            elif result == -1:
                # Giá trị nhập vào NHỎ HƠN Flag -> Cần tăng lên
                low = mid + 1
            else:
                # Giá trị nhập vào LỚN HƠN Flag -> Cần giảm xuống
                high = mid - 1
        
        if not char_found:
            flag += "?"
            print(f"[!] Không tìm thấy ký tự tại index {i}. Tạm đánh dấu '?'")

    print("\n" + "="*50)
    print(f"FLAG FINAL: {flag}")
    print("="*50)
    p.close()

if __name__ == "__main__":
    solve()