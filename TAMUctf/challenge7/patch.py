from pwn import *

# Load binary
elf = ELF('./challenge7')

# Patch hàm sub_32D0 (offset 0x32D0)
# asm('mov eax, 1; ret') -> \xb8\x01\x00\x00\x00\xc3
elf.asm(0x32D0, 'mov eax, 1; ret')

# Lưu thành file mới để dùng cho Angr hoặc chạy local
elf.save('./challenge7_patched')