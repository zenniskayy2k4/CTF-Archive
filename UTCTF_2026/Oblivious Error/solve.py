from pwn import *
from Crypto.Util.number import long_to_bytes

def solve():
    # 1. Khởi tạo kết nối
    host, port = 'challenge.utctf.live', 8379
    io = remote(host, port)

    log.info("Đang lấy thông số từ server...")
    
    # 2. Đọc các tham số N, e, x0, x1
    io.recvuntil(b"N = ")
    N = int(io.recvline().strip())
    io.recvuntil(b"e = ")
    e = int(io.recvline().strip())
    io.recvuntil(b"x0: ")
    x0 = int(io.recvline().strip())
    io.recvuntil(b"x1: ")
    x1 = int(io.recvline().strip())

    # 3. Tính toán k dựa trên lỗi logic: v = (x0 + (int(k) ^ e)) % N 
    # Mục tiêu: Khiến (v - x1) = 1 để triệt tiêu lớp mù RSA (1^d = 1)
    # Công thức: (x0 + (k ^ e)) - x1 = 1  => k ^ e = x1 - x0 + 1
    target_k = ((x1 - x0 + 1) % N) ^ e

    log.info(f"Giá trị k tối ưu: {target_k}")

    # 4. Gửi k cho server
    io.sendlineafter(b"Please pick a value k.", str(target_k).encode())

    # 5. Nhận và xử lý các bản tin trả về
    log.info("Đang nhận tin nhắn mã hóa...")
    io.recvuntil(b"Message 1:  ")
    c0 = int(io.recvline().strip())
    io.recvuntil(b"Message 2:  ")
    c1 = int(io.recvline().strip())

    # 6. Giải mã flag từ Message 2 (Tin nhắn bị mất) 
    # Vì v - x1 = 1, nên Message 2 = Flag + 1 mod N
    m1 = (c1 - 1) % N
    
    print("\n" + "="*30)
    try:
        flag = long_to_bytes(m1).decode()
        print(f"[+] FLAG: {flag}")
    except:
        # Trường hợp server dùng XOR thay vì cộng/trừ
        flag = long_to_bytes(c1 ^ 1).decode()
        print(f"[+] FLAG (XOR variant): {flag}")
    print("="*30 + "\n")

    io.close()

if __name__ == "__main__":
    solve()