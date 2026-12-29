#!/usr/bin/env python3
import base64, os, socket, struct, sys, time, math, itertools

KEY = "x3JJHMbDL1EzLkh9GBhXDw=="
MASK = b"\x12\x34\x56\x78"   # easywsclient fixed mask in this binary
BAD = {"Invalid", "Incorrect position", "Initial", ""}


def recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n-len(b))
        if not c:
            raise EOFError("closed")
        b += c
    return b


def ws_connect(host, port, timeout=8):
    s = socket.create_connection((host, port), timeout=timeout)
    s.settimeout(timeout)
    req = (
        "GET / HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {KEY}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )
    s.sendall(req.encode())
    data = b""
    while b"\r\n\r\n" not in data:
        data += s.recv(4096)
    if b" 101 " not in data.split(b"\r\n", 1)[0]:
        raise RuntimeError(data.decode(errors="replace"))
    return s


def send_text(s, msg):
    p = msg.encode()
    n = len(p)
    f = bytearray([0x81])
    if n < 126:
        f.append(0x80 | n)
    elif n < 65536:
        f += bytes([0x80 | 126]) + struct.pack(">H", n)
    else:
        f += bytes([0x80 | 127]) + struct.pack(">Q", n)
    f += MASK
    f += bytes(ch ^ MASK[i & 3] for i, ch in enumerate(p))
    s.sendall(f)


def recv_frame(s):
    b1, b2 = recvn(s, 2)
    op = b1 & 0x0f
    n = b2 & 0x7f
    masked = b2 & 0x80
    if n == 126:
        n = struct.unpack(">H", recvn(s, 2))[0]
    elif n == 127:
        n = struct.unpack(">Q", recvn(s, 8))[0]
    mask = recvn(s, 4) if masked else b""
    data = recvn(s, n)
    if masked:
        data = bytes(ch ^ mask[i & 3] for i, ch in enumerate(data))
    if op == 8:
        return None
    return data.decode(errors="replace")


def query(s, x, y, z):
    msg = f"pos[{x:.6f},{y:.6f},{z:.6f}]"
    send_text(s, msg)
    r = recv_frame(s)
    return msg, r


def cubes():
    # Decompiled logic:
    # do seed = (1103515245*seed+12345)&0x7fffffff while (unsigned)(seed%401-100) <= 200
    # store x, z, then y in memory; drawing reads (x,y,z).
    seed = 0xDEADBEEF
    out = []
    for i in range(40):
        vals = []
        for _ in range(3):
            while True:
                seed = (1103515245 * seed + 12345) & 0x7fffffff
                t = (seed % 401) - 100
                # emulate unsigned comparison from Hex-Rays
                if not (0 <= t <= 200):
                    break
            vals.append((seed % 401) - 200)
        x = float(vals[0])
        z = float(vals[1])
        y = float(vals[2])
        out.append((i, x, y, z))
    return out


def add_unique(lst, seen, item):
    # round to avoid duplicate spam
    key = tuple(round(v, 4) if isinstance(v, float) else v for v in item[1:])
    if key not in seen:
        seen.add(key)
        lst.append(item)


def projected_candidates():
    cand, seen = [], set()
    # The sent position is the player target, not the far cube. Project every out-of-box cube
    # back onto/just outside the visible movement box.
    origins = [
        (0.0, 0.0, 0.0),
        (0.0, 2.5, 0.0),
        (0.0, 3.5, 0.0),
    ]
    planes = []
    for lim in [24.5, 24.85, 24.95, 25.0, 25.05, 25.1, 25.5, 26.0]:
        planes.append(('x', lim)); planes.append(('x', -lim))
        planes.append(('z', lim)); planes.append(('z', -lim))
    for lim in [-1.0, -0.5, -0.1, 0.0, 2.5, 3.5, 49.5, 50.0, 50.5]:
        planes.append(('y', lim))

    # small push along ray: exact face, just inside, just outside
    pushes = [-0.02, -0.005, 0.0, 0.005, 0.02, 0.05]

    for idx, cx, cy, cz in cubes():
        for ox, oy, oz in origins:
            dx, dy, dz = cx-ox, cy-oy, cz-oz
            for axis, val in planes:
                denom = {'x': dx, 'y': dy, 'z': dz}[axis]
                if abs(denom) < 1e-9:
                    continue
                numer = {'x': val-ox, 'y': val-oy, 'z': val-oz}[axis]
                t = numer / denom
                if t <= 0:
                    continue
                # We only want the first-ish intersection around the game box, not the far cube.
                if t > 0.35:
                    continue
                for push in pushes:
                    tt = t * (1.0 + push)
                    x = ox + dx*tt
                    y = oy + dy*tt
                    z = oz + dz*tt
                    # Server seems to dislike very high y; keep a generous valid shell.
                    if not (-2.0 <= y <= 52.0 and -35.0 <= x <= 35.0 and -35.0 <= z <= 35.0):
                        continue
                    add_unique(cand, seen, (idx, x, y, z, f"cube{idx}@{axis}={val:g} push={push:g} origin=({ox:g},{oy:g},{oz:g})"))

    # Priority: close to faces, then floor/top center-ish.
    cand.sort(key=lambda it: (
        0 if (abs(abs(it[1])-25) < 2 or abs(abs(it[3])-25) < 2) else 1,
        abs(it[2]-3.5),
        abs(it[1])+abs(it[3])
    ))
    return cand


def main():
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} HOST PORT [start_index]")
        sys.exit(1)
    host, port = sys.argv[1], int(sys.argv[2])
    start = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    cand = projected_candidates()
    print(f"[*] generated {len(cand)} projected/intersection candidates")
    print("[*] first cubes:")
    for i,c in enumerate(cubes()[:8]):
        print(f"    cube {c[0]:02d}: center xyz=({c[1]:.1f},{c[2]:.1f},{c[3]:.1f})")

    s = ws_connect(host, port)
    try:
        # Prime with actual initial client position.
        msg, r = query(s, 0.0, 3.5, 0.0)
        print(f"[prime] {msg} -> {r}")
        for n, item in enumerate(cand[start:], start):
            idx, x, y, z, why = item
            try:
                msg, r = query(s, x, y, z)
            except (socket.timeout, EOFError, ConnectionResetError, BrokenPipeError) as e:
                print(f"[!] reconnect at {n}: {e}")
                try: s.close()
                except Exception: pass
                s = ws_connect(host, port)
                msg, r = query(s, x, y, z)
            if n < start + 80 or n % 200 == 0 or r not in BAD:
                print(f"[{n:05d}] {why} xyz=({x:.6f},{y:.6f},{z:.6f}) {msg} -> {r}", flush=True)
            if r not in BAD:
                print("[+] interesting response, stop")
                return
    finally:
        try: s.close()
        except Exception: pass
    print("[-] no flag in projected set")

if __name__ == '__main__':
    main()
