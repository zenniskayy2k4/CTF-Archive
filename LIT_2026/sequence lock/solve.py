#!/usr/bin/env python3

target = bytes.fromhex("cdff9be99aa6d6ae25b30ff7ea4090de423cf511")

fib = [1, 1]
for _ in range(18):
    fib.append(fib[-1] + fib[-2])

state = 0xAA
body = bytearray()

for i, t in enumerate(target):
    x = t ^ state
    ch = (x - fib[i]) & 0xFF
    body.append(ch)
    state = t

flag = b"LITCTF{" + body + b"}"
print(flag.decode())