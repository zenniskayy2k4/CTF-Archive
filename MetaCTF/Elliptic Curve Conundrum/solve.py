#!/usr/bin/env python3
import re
import socket
import ssl
import sys
from concurrent.futures import ThreadPoolExecutor


N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def inv(x):
    return pow(x % N, -1, N)


def long_to_bytes(x):
    if x == 0:
        return b"\x00"
    return x.to_bytes((x.bit_length() + 7) // 8, "big")


def recv_until(sock, marker, limit=8192):
    data = b""
    while marker not in data:
        chunk = sock.recv(1024)
        if not chunk:
            break
        data += chunk
        if len(data) > limit:
            break
    return data


def connect(host, port, use_ssl):
    sock = socket.create_connection((host, port), timeout=8)
    sock.settimeout(8)
    if not use_ssl:
        return sock
    ctx = ssl.create_default_context()
    return ctx.wrap_socket(sock, server_hostname=host)


def get_signature(host, port, msg, use_ssl):
    with connect(host, port, use_ssl) as sock:
        recv_until(sock, b"option > ")
        sock.sendall(b"2\n")
        recv_until(sock, b"msg > ")
        sock.sendall(msg + b"\n")
        out = recv_until(sock, b")")

    m_msg = re.search(rb"msg = ([0-9]+)", out)
    m_sig = re.search(rb"r,s = \(([0-9]+),([0-9]+)\)", out)
    if not m_msg or not m_sig:
        raise ValueError(out.decode(errors="replace"))

    z = int(m_msg.group(1))
    r = int(m_sig.group(1))
    s = int(m_sig.group(2))
    return z, r, s, out


def recover_private_key(sig1, sig2):
    z1, r1, s1, _ = sig1
    z2, r2, s2, _ = sig2
    if r1 != r2:
        return None

    # ECDSA with reused nonce:
    # s = k^-1 * (z + d*r) mod n
    k = ((z1 - z2) * inv(s1 - s2)) % N
    d = ((s1 * k - z1) * inv(r1)) % N
    return d


def main():
    if len(sys.argv) not in (3, 4):
        print(f"Usage: {sys.argv[0]} <host> <port> [--ssl]")
        print(f"Example local: {sys.argv[0]} 127.0.0.1 9000")
        print(f"Example remote: {sys.argv[0]} example.live.sbhost.io 1337 --ssl")
        raise SystemExit(1)

    host = sys.argv[1]
    port = int(sys.argv[2])
    use_ssl = len(sys.argv) == 4 and sys.argv[3] == "--ssl"

    for attempt in range(1, 80):
        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(get_signature, host, port, b"A", use_ssl)
            f2 = pool.submit(get_signature, host, port, b"B", use_ssl)
            sig1 = f1.result()
            sig2 = f2.result()

        print(f"attempt {attempt}: r1 == r2 -> {sig1[1] == sig2[1]}")
        d = recover_private_key(sig1, sig2)
        if d is None:
            continue

        inner = long_to_bytes(d)
        try:
            inner_text = inner.decode()
        except UnicodeDecodeError:
            inner_text = inner.hex()

        print(f"private d = {d}")
        print(f"flag = MetaCTF{{{inner_text}}}")
        return

    raise SystemExit("Could not catch two signatures with the same nonce; retry.")


if __name__ == "__main__":
    main()
