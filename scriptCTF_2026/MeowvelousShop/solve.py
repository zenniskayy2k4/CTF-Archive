#!/usr/bin/env python3
from pwn import *
import sys

HOST = "challs.scriptsorcerers.xyz"
PORT = 10276

if len(sys.argv) == 3:
    HOST = sys.argv[1]
    PORT = int(sys.argv[2])

io = remote(HOST, PORT)

io.sendlineafter(b"> ", b"2")
io.sendlineafter(b"enter new membership ID: ", b"N0Fl4gY37")

io.sendlineafter(b"> ", b"4")

io.interactive()