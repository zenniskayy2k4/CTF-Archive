#!/usr/bin/env python3
import base64
import os
import socket
import struct
import sys
import time


def recvn(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError("socket closed")
        data += chunk
    return data


def ws_handshake(sock, host, port):
    key = base64.b64encode(os.urandom(16)).decode()

    req = (
        "GET / HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )

    sock.sendall(req.encode())

    resp = b""
    while b"\r\n\r\n" not in resp:
        resp += sock.recv(4096)

    status = resp.split(b"\r\n", 1)[0]
    if b" 101 " not in status:
        raise RuntimeError(f"WebSocket handshake failed:\n{resp.decode(errors='replace')}")

    print("[+] websocket connected")


def send_text(sock, msg):
    payload = msg.encode()
    n = len(payload)

    frame = bytearray()
    frame.append(0x81)  # FIN + text frame

    # Client -> server WebSocket frames must be masked.
    if n < 126:
        frame.append(0x80 | n)
    elif n < 65536:
        frame.append(0x80 | 126)
        frame += struct.pack(">H", n)
    else:
        frame.append(0x80 | 127)
        frame += struct.pack(">Q", n)

    mask = os.urandom(4)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))

    sock.sendall(frame + mask + masked)


def recv_frame(sock):
    b1, b2 = recvn(sock, 2)
    opcode = b1 & 0x0F

    masked = b2 & 0x80
    n = b2 & 0x7F

    if n == 126:
        n = struct.unpack(">H", recvn(sock, 2))[0]
    elif n == 127:
        n = struct.unpack(">Q", recvn(sock, 8))[0]

    mask = recvn(sock, 4) if masked else b""
    data = recvn(sock, n)

    if masked:
        data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))

    if opcode == 8:
        return None

    return data.decode(errors="replace")


def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} HOST PORT")
        print(f"Example: {sys.argv[0]} chall.blackpinker.com 12345")
        sys.exit(1)

    host = sys.argv[1]
    port = int(sys.argv[2])

    # Format là pos[z,y,x].
    payloads = [
        # y vượt trần box: client chỉ cho y <= 49.5
        "pos[0.000000,50.100000,0.000000]",
        "pos[0.000000,1000.000000,0.000000]",

        # z/x vượt tường box: client chỉ cho [-24.5, 24.5]
        "pos[25.100000,3.500000,0.000000]",
        "pos[-25.100000,3.500000,0.000000]",
        "pos[0.000000,3.500000,25.100000]",
        "pos[0.000000,3.500000,-25.100000]",

        # brute “ra khỏi hộp” mọi hướng, tránh nhầm thứ tự trục
        "pos[999.000000,999.000000,999.000000]",
        "pos[-999.000000,999.000000,-999.000000]",
    ]

    with socket.create_connection((host, port), timeout=5) as sock:
        sock.settimeout(5)
        ws_handshake(sock, host, port)

        for p in payloads:
            print(f"[>] {p}")
            send_text(sock, p)

            try:
                reply = recv_frame(sock)
            except socket.timeout:
                print("[<] timeout")
                continue

            print(f"[<] {reply}")

            if reply and ("{" in reply or "flag" in reply.lower() or "ctf" in reply.lower()):
                print("[+] looks like flag/status found")
                break

            time.sleep(0.2)


if __name__ == "__main__":
    main()