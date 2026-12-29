#!/usr/bin/env python3
import socket, struct, sys, math, time, itertools

MASK = b"\x12\x34\x56\x78"
WS_KEY = "x3JJHMbDL1EzLkh9GBhXDw=="


def recvn(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise EOFError("socket closed")
        data += chunk
    return data


def ws_connect(host, port, timeout=5):
    s = socket.create_connection((host, int(port)), timeout=timeout)
    s.settimeout(timeout)
    req = (
        "GET / HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {WS_KEY}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "\r\n"
    )
    s.sendall(req.encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        part = s.recv(4096)
        if not part:
            raise EOFError("closed during handshake")
        resp += part
    if b" 101 " not in resp.split(b"\r\n", 1)[0]:
        raise RuntimeError(resp.decode(errors="replace"))
    return s


def send_text(sock, msg):
    p = msg.encode()
    frame = bytearray([0x81])
    n = len(p)
    if n < 126:
        frame.append(0x80 | n)
    elif n < 65536:
        frame.append(0x80 | 126)
        frame += struct.pack(">H", n)
    else:
        frame.append(0x80 | 127)
        frame += struct.pack(">Q", n)
    frame += MASK
    frame += bytes(b ^ MASK[i & 3] for i, b in enumerate(p))
    sock.sendall(frame)


def recv_frame(sock, timeout=3):
    sock.settimeout(timeout)
    try:
        b1, b2 = recvn(sock, 2)
    except socket.timeout:
        return "<timeout>"
    opcode = b1 & 0xf
    n = b2 & 0x7f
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
    # Confirmed from patched local client: memory camera=(x,y,z) => pos[x,y,z]
    return f"pos[{x:.6f},{y:.6f},{z:.6f}]"


def is_interesting(r):
    if r is None:
        return False
    bad = {"Incorrect position", "Invalid", "<timeout>", "<close>"}
    return r not in bad or "{" in r or "ctf" in r.lower() or "flag" in r.lower()


def send_pos(sock, p, label=""):
    msg = fmt(*p)
    send_text(sock, msg)
    r = recv_frame(sock)
    if label:
        print(f"{label} {p} -> {r}")
    if is_interesting(r):
        print(f"[+] interesting at {p}: {r}")
        return r
    return r


def lcg_points():
    seed = 0xDEADBEEF
    def nxt(s):
        return (1103515245 * s + 12345) & 0x7fffffff
    def gen():
        nonlocal seed
        while True:
            seed = nxt(seed)
            r = seed % 401
            # accept r outside [100,300], coordinate = r-200
            if not (100 <= r <= 300):
                return float(r - 200)
    pts = []
    for i in range(40):
        x = gen(); z = gen(); y0 = gen()
        pts.append((i, x, y0, z))
    return pts


def cube_surface_targets():
    # The binary draws each generated cube roughly at x±5, z±5, y0..y0+10.
    # Direct center teleports often become Invalid, so try outside faces/top instead.
    targets = []
    epses = [0.05, 0.25, 0.6, 1.0]
    for i, x, y0, z in lcg_points():
        for e in epses:
            cand = [
                (x, y0 + 5, z),              # center, for reference
                (x, y0 + 10 + e, z),         # above top
                (x + 5 + e, y0 + 5, z),
                (x - 5 - e, y0 + 5, z),
                (x, y0 + 5, z + 5 + e),
                (x, y0 + 5, z - 5 - e),
                (x + 5 + e, y0 + 10 + e, z + 5 + e),
                (x - 5 - e, y0 + 10 + e, z - 5 - e),
            ]
            for p in cand:
                targets.append((i, p))
    # Dedup keeping order.
    seen = set(); out = []
    for i, p in targets:
        key = tuple(round(v, 3) for v in p)
        if key not in seen:
            seen.add(key); out.append((i, key))
    return out


def axis_path(start, target, step=12.0):
    # Safer than one huge teleport: move Y first at x=z=0, then X, then Z.
    cur = list(start)
    out = []
    for axis in [1, 0, 2]:
        dst = target[axis]
        while abs(dst - cur[axis]) > step:
            cur[axis] += step if dst > cur[axis] else -step
            out.append(tuple(cur))
        cur[axis] = dst
        out.append(tuple(cur))
    return out


def line_path(start, target, step=10.0):
    dist = math.sqrt(sum((target[i] - start[i]) ** 2 for i in range(3)))
    n = max(1, int(math.ceil(dist / step)))
    return [tuple(start[i] + (target[i] - start[i]) * k / n for i in range(3)) for k in range(1, n + 1)]


def try_target(host, port, cube_id, target, mode, verbose=False):
    start = (0.0, 3.5, 0.0)
    try:
        s = ws_connect(host, port)
        r = send_pos(s, start)
        if is_interesting(r):
            return True
        path = axis_path(start, target) if mode == "axis" else line_path(start, target)
        for j, p in enumerate(path):
            r = send_pos(s, p)
            if verbose or r == "Invalid" or is_interesting(r):
                print(f"cube={cube_id:02d} mode={mode} step={j+1:03d}/{len(path):03d} pos=({p[0]:.3f},{p[1]:.3f},{p[2]:.3f}) -> {r}")
            if is_interesting(r):
                return True
            if r == "Invalid":
                return False
        return False
    except Exception as e:
        print(f"[!] cube={cube_id:02d} target={target} mode={mode} error: {e}")
        return False
    finally:
        try:
            s.close()
        except Exception:
            pass


def quick_sanity(host, port):
    tests = [
        (0, 3.5, 0),
        (1.25, 2.75, 7.75),
        (26, -1, 26),
        (0, 51, 0),
    ]
    s = ws_connect(host, port)
    for p in tests:
        print(f"sanity send {fmt(*p)}")
        print(" ->", send_pos(s, p))
    s.close()


def main():
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} HOST PORT [sanity|walk]", file=sys.stderr)
        sys.exit(1)
    host, port = sys.argv[1], int(sys.argv[2])
    mode_arg = sys.argv[3] if len(sys.argv) > 3 else "walk"

    if mode_arg == "sanity":
        quick_sanity(host, port)
        return

    targets = cube_surface_targets()
    print(f"[*] generated {len(targets)} cube surface targets")
    print("[*] Using correct format pos[x,y,z]. Stop if you see a flag/anything not Invalid/Incorrect.")
    for n, (cube_id, target) in enumerate(targets):
        if n % 20 == 0:
            print(f"[*] progress {n}/{len(targets)} cube={cube_id:02d} target={target}")
        for mode in ["axis", "line"]:
            if try_target(host, port, cube_id, target, mode, verbose=False):
                return
    print("[-] finished all generated cube surface targets; no flag found")

if __name__ == "__main__":
    main()
