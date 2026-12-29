#!/usr/bin/env python3
import itertools
import socket
import struct
import sys
import time

CLIENT_KEY = "x3JJHMbDL1EzLkh9GBhXDw=="
MASK = bytes.fromhex("12345678")


def recvn(s, n):
    out = b""
    while len(out) < n:
        c = s.recv(n - len(out))
        if not c:
            raise EOFError("socket closed")
        out += c
    return out


def ws_handshake(s, host, port):
    req = (
        "GET / HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {CLIENT_KEY}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )
    s.sendall(req.encode())
    data = b""
    while b"\r\n\r\n" not in data:
        data += s.recv(4096)
    if b" 101 " not in data.split(b"\r\n", 1)[0]:
        raise RuntimeError(data.decode(errors="replace"))


def send_text(s, msg):
    p = msg.encode()
    frame = bytearray([0x81])
    if len(p) < 126:
        frame.append(0x80 | len(p))
    else:
        frame.append(0x80 | 126)
        frame += struct.pack(">H", len(p))
    frame += MASK
    frame += bytes(b ^ MASK[i & 3] for i, b in enumerate(p))
    s.sendall(frame)


def recv_frame(s, timeout=2.0):
    s.settimeout(timeout)
    try:
        b1, b2 = recvn(s, 2)
    except socket.timeout:
        return "<timeout>"
    op = b1 & 0xf
    n = b2 & 0x7f
    masked = b2 & 0x80
    if n == 126:
        n = struct.unpack(">H", recvn(s, 2))[0]
    elif n == 127:
        n = struct.unpack(">Q", recvn(s, 8))[0]
    mask = recvn(s, 4) if masked else b""
    data = recvn(s, n)
    if masked:
        data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
    if op == 8:
        return "<close>"
    return data.decode(errors="replace")


def msg_from_xyz(x, y, z):
    # Binary thật build chuỗi theo thứ tự pos[z,y,x].
    return f"pos[{z:.6f},{y:.6f},{x:.6f}]"


def query(host, port, x, y, z, initial=True):
    with socket.create_connection((host, port), timeout=5) as s:
        ws_handshake(s, host, port)
        if initial:
            send_text(s, msg_from_xyz(0.0, 3.5, 0.0))
            r0 = recv_frame(s, 1.0)
        else:
            r0 = None
        m = msg_from_xyz(x, y, z)
        send_text(s, m)
        r = recv_frame(s, 2.0)
        return m, r0, r


def interesting(r):
    if r is None:
        return False
    lo = r.lower()
    return ("hcmus" in lo) or ("ctf" in lo) or ("flag" in lo) or ("{" in r) or (r not in ("Invalid", "Incorrect position", "<timeout>", "<close>", "OK"))


def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} HOST PORT")
        sys.exit(1)
    host, port = sys.argv[1], int(sys.argv[2])

    # Room trong client: x,z ~= [-24.5,24.5], y ~= [2.5,49.5].
    # Vẽ tường ở x/z ~= +-25 và y từ 0 tới 50, nên thử shell/corner trước.
    eps = [0.01, 0.1, 0.5, 1.0]
    candidates = []

    # 8 góc ngoài hộp: dễ là ý của hint "out of the box".
    for e in eps:
        for x in (-25-e, 25+e):
            for y in (-e, 50+e):
                for z in (-25-e, 25+e):
                    candidates.append((x, y, z))

    # 12 cạnh ngoài hộp, lấy midpoint cạnh.
    for e in eps:
        for x in (-25-e, 25+e):
            for z in (-25-e, 25+e):
                candidates.append((x, 25.0, z))
        for x in (-25-e, 25+e):
            for y in (-e, 50+e):
                candidates.append((x, y, 0.0))
        for z in (-25-e, 25+e):
            for y in (-e, 50+e):
                candidates.append((0.0, y, z))

    # 6 mặt ngoài hộp, tâm mỗi mặt.
    for e in eps:
        candidates += [
            (25+e, 25.0, 0.0), (-25-e, 25.0, 0.0),
            (0.0, 50+e, 0.0), (0.0, -e, 0.0),
            (0.0, 25.0, 25+e), (0.0, 25.0, -25-e),
        ]

    # Thêm vài điểm biên clamp camera thật.
    for x in (-24.5, 0.0, 24.5):
        for y in (2.5, 3.5, 49.5):
            for z in (-24.5, 0.0, 24.5):
                if (x, y, z) != (0.0, 3.5, 0.0):
                    candidates.append((x, y, z))

    seen = set()
    uniq = []
    for p in candidates:
        key = tuple(round(v, 6) for v in p)
        if key not in seen:
            seen.add(key)
            uniq.append(p)

    print(f"[*] trying {len(uniq)} box/shell positions")
    for i, (x, y, z) in enumerate(uniq):
        try:
            msg, r0, r = query(host, port, x, y, z)
        except Exception as ex:
            print(f"[!] {i}: error {ex}")
            continue
        print(f"[{i:03}] xyz=({x:.3f},{y:.3f},{z:.3f}) send={msg} -> {r}")
        if interesting(r):
            print("[+] interesting response, stop")
            return
        time.sleep(0.05)

    print("[-] no flag in box shell set")

if __name__ == '__main__':
    main()
