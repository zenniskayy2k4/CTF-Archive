from pwn import *
from Crypto.Util.number import long_to_bytes

def solve():
    # Cấu hình kết nối tới server
    host = "tjc.tf"
    port = 31001
    
    r = remote(host, port)
    
    # 1. Thu thập các thông số RSA từ màn hình chào mừng
    r.recvuntil(b"n = ")
    n = int(r.recvline().strip())
    
    r.recvuntil(b"e = ")
    e = int(r.recvline().strip())
    
    r.recvuntil(b"ciphertext = ")
    c = int(r.recvline().strip())
    
    print(f"[*] Lấy được tham số RSA thành công!")
    print(f"n = {n}")
    
    # Số truy vấn cần gửi chính là độ dài bit của n
    num_queries = n.bit_length()
    print(f"[*] Bắt đầu gửi {num_queries} truy vấn tới máy chủ (sẽ mất một chút thời gian)...")
    
    c_curr = c
    multiplier = pow(2, e, n)
    
    # Sử dụng phân số tử/mẫu dưới dạng số nguyên lớn để tính toán chuẩn xác
    low_num = 0
    high_num = n
    
    for i in range(num_queries):
        # Tính C_new = C_old * 2^e mod n (Tương đương việc x2 bản rõ)
        c_curr = (c_curr * multiplier) % n
        
        # Gửi truy vấn
        r.recvuntil(b"> ")
        r.sendline(b"1")
        
        r.recvuntil(b"ciphertext = ")
        r.sendline(str(c_curr).encode())
        
        r.recvuntil(b"lsb = ")
        lsb = int(r.recvline().strip())
        
        # Cập nhật biên độ Binary Search
        mid_num = low_num + high_num
        low_num *= 2
        high_num *= 2
        
        if lsb == 1:
            low_num = mid_num
        else:
            high_num = mid_num
            
        # In tiến độ cho mỗi 50 queries
        if (i + 1) % 50 == 0 or i == num_queries - 1:
            print(f"[+] Tiến độ: {i + 1}/{num_queries} queries hoàn thành")

    r.close()
    
    # 3. Tính toán ra thông điệp ban đầu từ khoản giới hạn
    denom = 1 << num_queries
    # Phép toán tương đương math.ceil(low_num / denom) cho số nguyên
    m = (low_num + denom - 1) // denom
    
    flag = long_to_bytes(m)
    print(flag.decode(errors='ignore'))

if __name__ == "__main__":
    # Ẩn các log debug mặc định của pwntools cho dễ nhìn
    context.log_level = 'error' 
    solve()