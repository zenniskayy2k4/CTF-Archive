#!/usr/bin/env python3
import base64
import hashlib
import socket
import struct
import sys
import time

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
CLIENT_KEY = "x3JJHMbDL1EzLkh9GBhXDw=="          # same as the original client
MASK = bytes.fromhex("12345678")                 # same as easywsclient in the binary


def recvn(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError("socket closed")
        data += chunk
    return data


def ws_handshake(sock, host, port):
    req = (
        "GET / HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {CLIENT_KEY}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )
    sock.sendall(req.encode())

    resp = b""
    while b"\r\n\r\n" not in resp:
        part = sock.recv(4096)
        if not part:
            raise EOFError("closed during handshake")
        resp += part

    if b" 101 " not in resp.split(b"\r\n", 1)[0]:
        raise RuntimeError(resp.decode(errors="replace"))


def send_text(sock, msg):
    payload = msg.encode()
    n = len(payload)

    frame = bytearray()
    frame.append(0x81)  # FIN + text

    if n < 126:
        frame.append(0x80 | n)
    elif n < 65536:
        frame.append(0x80 | 126)
        frame += struct.pack(">H", n)
    else:
        frame.append(0x80 | 127)
        frame += struct.pack(">Q", n)

    frame += MASK
    frame += bytes(b ^ MASK[i & 3] for i, b in enumerate(payload))
    sock.sendall(frame)


def recv_frame(sock, timeout=2.0):
    sock.settimeout(timeout)
    try:
        b1, b2 = recvn(sock, 2)
    except socket.timeout:
        return "<timeout>"

    opcode = b1 & 0x0F
    n = b2 & 0x7F
    masked = b2 & 0x80

    if n == 126:
        n = struct.unpack(">H", recvn(sock, 2))[0]
    elif n == 127:
        n = struct.unpack(">Q", recvn(sock, 8))[0]

    mask = recvn(sock, 4) if masked else b""
    data = recvn(sock, n)
    if masked:
        data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))

    if opcode == 8:
        return "<close>"
    return data.decode(errors="replace")


def fmt(x, y, z):
    # Captured from real client: pos[x,y,z]
    return f"pos[{x:.6f},{y:.6f},{z:.6f}]"


def hidden_cube_centers():
    seed = 0xDEADBEEF

    def nxt(s):
        return (1103515245 * s + 12345) & 0x7fffffff

    def gen_coord():
        nonlocal seed
        while True:
            seed = nxt(seed)
            r = seed % 401
            # Binary condition: while ((unsigned)(r - 100) <= 200)
            # Accept only values outside [100, 300], then subtract 200.
            if not (((r - 100) & 0xffffffff) <= 200):
                return float(r - 200)

    pts = []
    for _ in range(40):
        x = gen_coord()
        z = gen_coord()
        y_base = gen_coord()
        # Cubes are drawn from y_base to y_base + 10, so use center.
        pts.append((x, y_base + 5.0, z))
    return pts


def try_payload(host, port, payloads):
    with socket.create_connection((host, port), timeout=5) as sock:
        ws_handshake(sock, host, port)
        for p in payloads:
            print(f"[>] {p}")
            send_text(sock, p)
            r = recv_frame(sock, timeout=3.0)
            print(f"[<] {r}")
            if r and r not in ("Invalid", "<timeout>", "<close>"):
                if "ctf" in r.lower() or "flag" in r.lower() or "{" in r:
                    print("[+] GOT IT")
                    return True
            time.sleep(0.1)
    return False


def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} HOST PORT")
        sys.exit(1)

    host = sys.argv[1]
    port = int(sys.argv[2])

    # First message from the real client.
    initial = fmt(0.0, 3.5, 0.0)

    print("[*] sanity: send exact initial client position")
    try_payload(host, port, [initial])

    print("\n[*] trying generated out-of-box cube centers")
    for i, (x, y, z) in enumerate(hidden_cube_centers()):
        # Reconnect per candidate so a previous Invalid does not poison the session.
        print(f"\n[*] candidate {i}: x={x}, y={y}, z={z}")
        payloads = [initial, fmt(x, y, z)]
        try:
            if try_payload(host, port, payloads):
                return
        except Exception as e:
            print(f"[!] candidate {i} error: {e}")

    print("\n[-] no flag yet; try the boundary-only mode")
    boundary = [
        fmt(25.1, 3.5, 0.0),
        fmt(-25.1, 3.5, 0.0),
        fmt(0.0, 50.1, 0.0),
        fmt(0.0, 2.4, 0.0),
        fmt(0.0, 3.5, 25.1),
        fmt(0.0, 3.5, -25.1),
    ]
    for p in boundary:
        try_payload(host, port, [initial, p])


if __name__ == "__main__":
    main()
