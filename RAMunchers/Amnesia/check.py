from pwn import *
import base64
import time # Nhớ import time

context.log_level = 'info'

with open('scanner', 'rb') as f:
    b64_data = base64.b64encode(f.read()).decode()

r = remote('10.42.77.10', 1337)
r.recvuntil(b'# ')

log.info(f"Đang gửi {len(b64_data)} bytes dữ liệu. Vui lòng đợi...")

r.sendline(b"cat << 'EOF' > scan.b64")

# Chia nhỏ block và bắt buộc phải có thời gian nghỉ
chunk_size = 512
for i in range(0, len(b64_data), chunk_size):
    r.sendline(b64_data[i:i+chunk_size].encode())
    time.sleep(0.05)  # CHÌA KHÓA NẰM Ở ĐÂY: Dừng 50ms mỗi block
    
r.sendline(b"EOF")
r.recvuntil(b'# ')

log.success("Đã upload xong! Đang tiến hành quét RAM...")
r.sendline(b'base64 -d scan.b64 > scanner')
r.sendline(b'chmod +x scanner')

# Chạy tool
r.sendline(b'./scanner')

r.interactive()