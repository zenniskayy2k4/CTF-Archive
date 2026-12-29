#!/usr/bin/env python3
import base64
import itertools
import math
import os
import socket
import struct
import sys
import time

# De-matrix helper: forge the same WebSocket style as the provided client.
# It tests positions obtained by de-projecting bright pixels of skybox.hdr
# through the same equirectangular mapping used by cubemap.fs.

MASK = b"\x12\x34\x56\x78"
WS_KEY = "x3JJHMbDL1EzLkh9GBhXDw=="
W, H = 1024, 512

# Bright sun/reflection candidates measured from resources/skybox.hdr.
# Keep several because HDR gamma / cubemap flip can move the perceived marker.
PIXELS = [
    (593.0, 246.0),       # maximum luminance pixel in decoded HDR
    (592.667, 245.333),   # centroid of top 3 brightest pixels
    (590.0, 247.0),       # visually centered sun/reflection estimate
    (591.49, 151.25),     # high-brightness cloud centroid, just in case
    (588.32, 147.49),
]


def recvn(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError("socket closed")
        data += chunk
    return data


def ws_connect(host, port, timeout=4):
    sock = socket.create_connection((host, port), timeout=timeout)
    sock.settimeout(timeout)
    req = (
        "GET / HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {WS_KEY}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )
    sock.sendall(req.encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        resp += sock.recv(4096)
    if b" 101 " not in resp.split(b"\r\n", 1)[0]:
        raise RuntimeError(resp.decode(errors="replace"))
    return sock


def send_text(sock, msg):
    payload = msg.encode()
    n = len(payload)
    frame = bytearray([0x81])
    if n < 126:
        frame.append(0x80 | n)
    elif n < 65536:
        frame.append(0x80 | 126)
        frame += struct.pack(">H", n)
    else:
        frame.append(0x80 | 127)
        frame += struct.pack(">Q", n)
    masked = bytes(b ^ MASK[i & 3] for i, b in enumerate(payload))
    sock.sendall(frame + MASK + masked)


def recv_frame(sock):
    b1, b2 = recvn(sock, 2)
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
        return None
    return data.decode(errors="replace")


def pixel_to_dir(px, py):
    # cubemap.fs:
    # uv = vec2(atan(v.z, v.x), asin(v.y));
    # uv *= vec2(1/(2*pi), 1/pi); uv += 0.5;
    u = (px + 0.5) / W
    v = (py + 0.5) / H
    lon = (u - 0.5) * 2.0 * math.pi
    lat = (v - 0.5) * math.pi
    x = math.cos(lat) * math.cos(lon)
    y = math.sin(lat)
    z = math.cos(lat) * math.sin(lon)
    return (x, y, z)


def normalize(p):
    x, y, z = p
    r = math.sqrt(x*x + y*y + z*z)
    return (x/r, y/r, z/r)


def variants(d):
    x, y, z = d
    out = set()
    # vflipped in skybox.fs and possible x/z interpretation mistakes: enumerate all sane transforms.
    for sy in (1, -1):
        for sx in (1, -1):
            for sz in (1, -1):
                out.add(normalize((sx*x, sy*y, sz*z)))
                out.add(normalize((sx*z, sy*y, sz*x)))
    return sorted(out)


def intersect_side(d, origin_y=3.5, side=25.0):
    # Intersect ray P=(0,origin_y,0)+t*d with the first x/z side of square [-side,side]^2.
    x, y, z = d
    cand = []
    if abs(x) > 1e-9:
        for bx in (-side, side):
            t = bx / x
            if t > 0:
                p = (bx, origin_y + t*y, t*z)
                if abs(p[2]) <= side * 1.05:
                    cand.append((t, p))
    if abs(z) > 1e-9:
        for bz in (-side, side):
            t = bz / z
            if t > 0:
                p = (t*x, origin_y + t*y, bz)
                if abs(p[0]) <= side * 1.05:
                    cand.append((t, p))
    if not cand:
        return None
    return min(cand, key=lambda q: q[0])[1]


def base_candidates():
    seen = set()
    # Exact deprojection candidates.
    for px, py in PIXELS:
        d0 = pixel_to_dir(px, py)
        for d in variants(d0):
            for oy in (0.0, 2.5, 3.5):
                for side in (24.5, 24.95, 25.0, 25.05, 25.5, 26.0):
                    p = intersect_side(d, origin_y=oy, side=side)
                    if p is None:
                        continue
                    x, y, z = p
                    # Server accepts slightly-outside floor positions, but high corner positions often Invalid.
                    if -10.0 <= y <= 55.0 and abs(x) <= 30.0 and abs(z) <= 30.0:
                        key = (round(x, 3), round(y, 3), round(z, 3))
                        if key not in seen:
                            seen.add(key)
                            yield key

    # Focused local scan around the most likely sun/reflection hit on +X side.
    # From pixel (593,246) and origin_y=3.5: approx (25, 1.84, 13.66).
    centers = [
        (25.0, 1.84, 13.66),
        (25.0, 2.03, 13.07),
        (25.0, -1.66, 13.66),
        (25.0, -1.47, 13.07),
    ]
    for cx, cy, cz in centers:
        # Try all mirrored/swap versions too.
        seeds = []
        for sx in (1, -1):
            for sz in (1, -1):
                seeds.append((sx*cx, cy, sz*cz))
                seeds.append((sx*cz, cy, sz*cx))
        for x0, y0, z0 in seeds:
            for dx in (-0.5, -0.25, -0.1, 0, 0.1, 0.25, 0.5):
                for dy in (-0.5, -0.25, -0.1, 0, 0.1, 0.25, 0.5):
                    for dz in (-0.5, -0.25, -0.1, 0, 0.1, 0.25, 0.5):
                        x, y, z = x0+dx, y0+dy, z0+dz
                        if -30 <= x <= 30 and -10 <= y <= 55 and -30 <= z <= 30:
                            key = (round(x, 3), round(y, 3), round(z, 3))
                            if key not in seen:
                                seen.add(key)
                                yield key


def pos_msg_xyz(x, y, z):
    # Confirmed by patching local g_state: client sends pos[x,y,z].
    return f"pos[{x:.6f},{y:.6f},{z:.6f}]"


def interesting(reply):
    if reply is None:
        return False
    low = reply.lower()
    return ("{" in reply or "flag" in low or "ctf" in low or
            ("incorrect" not in low and "invalid" not in low))


def main():
    if len(sys.argv) != 3:
        print(f"Usage: {sys.argv[0]} HOST PORT")
        sys.exit(1)
    host, port = sys.argv[1], int(sys.argv[2])
    candidates = list(base_candidates())
    print(f"[*] generated {len(candidates)} sun/skybox deprojection candidates")

    sock = None
    sent = 0
    try:
        sock = ws_connect(host, port)
        for i, (x, y, z) in enumerate(candidates):
            if sent and sent % 200 == 0:
                try:
                    sock.close()
                except Exception:
                    pass
                time.sleep(0.2)
                sock = ws_connect(host, port)

            msg = pos_msg_xyz(x, y, z)
            try:
                send_text(sock, msg)
                reply = recv_frame(sock)
            except Exception as e:
                print(f"[!] reconnect after error at {i}: {e}")
                try:
                    sock.close()
                except Exception:
                    pass
                time.sleep(0.2)
                sock = ws_connect(host, port)
                send_text(sock, msg)
                reply = recv_frame(sock)

            sent += 1
            if i < 30 or interesting(reply):
                print(f"[{i:04d}] xyz=({x:.3f},{y:.3f},{z:.3f}) send={msg} -> {reply}")
            elif i % 250 == 0:
                print(f"[*] progress {i}/{len(candidates)} last={reply}")

            if interesting(reply):
                print("[+] FOUND / interesting response")
                return

        print("[-] no flag in sunscan candidates")
    finally:
        if sock:
            sock.close()


if __name__ == "__main__":
    main()
