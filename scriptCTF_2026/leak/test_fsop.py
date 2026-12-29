#!/usr/bin/env python3
import socket
import time
import re

HOST = "challs.scriptsorcerers.xyz"
PORT = 10391

def recvall(sock, timeout=1):
    sock.settimeout(timeout)
    data = b""
    while True:
        try:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        except Exception:
            break
    return data

def recv_until(sock, token=b"Enter input: ", timeout=3):
    sock.settimeout(timeout)
    data = b""
    while token not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    return data

tests = [
    [b"FSOP\n"],
    [b"FSOP\n", b"AAAA\n"],
    [b"FSOP\n", b"%p.%p.%p\n"],
    [b"FSOP\n", b"A" * 8 + b"\n"],
    [b"FSOP\n", b"A" * 64 + b"\n"],
    [b"FSOP\n", b"A" * 256 + b"\n"],
    [b"exit\n"],
    [b"quit\n"],
    [b"Bye\n"],
]

for idx, seq in enumerate(tests):
    print(f"\n===== TEST {idx} =====")
    s = socket.create_connection((HOST, PORT), timeout=5)
    banner = recv_until(s)
    print(banner.decode("latin-1", errors="replace"), end="")

    for payload in seq:
        print(f"[send] {payload!r}")
        s.sendall(payload)
        time.sleep(0.3)
        out = recvall(s, timeout=0.8)
        print(out.decode("latin-1", errors="replace"), end="")

    s.close()