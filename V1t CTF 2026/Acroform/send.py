#!/usr/bin/env python3
from pwn import *

HOST = "pwn.v1t.site"
PORT = 31339

io = remote(HOST, PORT)
io.recvuntil(b"EOF")
io.send(open("solve.js", "rb").read())
io.shutdown("send")
print(io.recvall(timeout=10).decode(errors="ignore"))