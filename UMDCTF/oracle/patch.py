from pwn import *
import os

elf = ELF('./oracle')

# Lệnh Assembly: xor eax, eax; ret
# Set giá trị trả về bằng 0 (false / bypass success)
bypass_code = asm('xor eax, eax; ret')

# 1. Bypass Anti-Debug (TracerPid check)
offset_tracer_check = 0x4370 
elf.write(offset_tracer_check, bypass_code)

# 2. Bypass Anti-VM (in/out trap)
offset_vm_check = 0x5220 
elf.write(offset_vm_check, bypass_code)

elf.save('./oracle_patched_v3')
os.chmod('./oracle_patched_v3', 0o755)
print("[+] Đã patch thành công v3 với xor eax, eax; ret")