from pwn import * # Dùng thư viện pwntools để tương tác với server
import sys

# Thay đổi host và port nếu cần
HOST = "chal.2025.ductf.net"
PORT = 30006

# Nếu chạy local
# r = process("./mass_massaging_fragmented_fragments")
# Nếu kết nối server
# r = remote(HOST, PORT)

# Dùng command line argument để dễ dàng chuyển đổi
if len(sys.argv) > 1 and sys.argv[1] == 'remote':
    r = remote("chal.2025.ductf.net", 30006) # Host/port thực tế của DUCTF 2023
else:
    r = process("./chall")

# 1. Đọc và bỏ qua public key ban đầu
r.recvuntil(b"Public Key: ")
initial_pub_key = r.recvline().strip()
log.info(f"Initial Public Key (ignored): {initial_pub_key.decode()}")

# 2. Lặp lại 20 lần để đạt đến điểm bất động
last_pub_key = b""
for i in range(20):
    log.info(f"Iteration {i+1}/20")
    r.sendlineafter(b"> ", b"1") # Chọn option 1
    r.recvuntil(b"Public Key: ")
    last_pub_key = r.recvline().strip()

log.success(f"Stable Public Key found: {last_pub_key.decode()}")

# 3. Xây dựng khóa bí mật từ public key cuối cùng
# pub key đang là một chuỗi hex dạng bytes, ví dụ b"a1b2c3d4"
# Chúng ta muốn lấy các giá trị byte ASCII của nó
# Ví dụ: b"a1b2" -> bytes([ord('a'), ord('1'), ord('b'), ord('2')]) -> b'\x61\x31\x62\x32'
priv_key_bytes = last_pub_key

# 4. Chuyển đổi chuỗi byte này thành một số nguyên lớn
# (little-endian hay big-endian không quan trọng vì getrandom không đảm bảo thứ tự,
# nhưng big-endian là mặc định và tự nhiên hơn)
priv_key_int = int.from_bytes(priv_key_bytes, 'big')

# 5. Chuyển số nguyên đó thành chuỗi hex để gửi đi
guess_hex = hex(priv_key_int)[2:] # Bỏ '0x' ở đầu
log.info(f"Calculated private key (guess) in hex: {guess_hex[:30]}...")

# 6. Gửi đáp án
r.sendlineafter(b"> ", b"3") # Chọn option 3
r.sendlineafter(b"Enter your guess (hex): ", guess_hex.encode())

# In ra flag
r.interactive()