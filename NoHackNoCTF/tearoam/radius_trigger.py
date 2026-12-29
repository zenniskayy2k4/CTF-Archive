#!/usr/bin/env python3
import hashlib
import hmac
import os
import socket
import struct
import sys

SECRET = b"testing123"

ACCESS_REQUEST = 1

ATTR_USER_NAME = 1
ATTR_NAS_IP_ADDRESS = 4
ATTR_REPLY_MESSAGE = 18
ATTR_EAP_MESSAGE = 79
ATTR_MESSAGE_AUTHENTICATOR = 80


def attr(t, v):
    return bytes([t, len(v) + 2]) + v


def parse_attrs(data):
    out = []
    i = 0
    while i + 2 <= len(data):
        t = data[i]
        l = data[i + 1]
        if l < 2 or i + l > len(data):
            break
        out.append((t, data[i + 2:i + l]))
        i += l
    return out


def build_request(identifier, identity):
    req_auth = os.urandom(16)

    # EAP Response Identity
    ident_b = identity.encode()
    eap = bytes([2, 1]) + struct.pack("!H", 5 + len(ident_b)) + bytes([1]) + ident_b

    body = b""
    body += attr(ATTR_USER_NAME, ident_b)
    body += attr(ATTR_NAS_IP_ADDRESS, socket.inet_aton("127.0.0.1"))
    body += attr(ATTR_EAP_MESSAGE, eap)
    body += attr(ATTR_MESSAGE_AUTHENTICATOR, b"\x00" * 16)

    length = 20 + len(body)
    header = struct.pack("!BBH", ACCESS_REQUEST, identifier, length) + req_auth

    ma = hmac.new(SECRET, header + body, hashlib.md5).digest()
    body = body[:-16] + ma

    return struct.pack("!BBH", ACCESS_REQUEST, identifier, 20 + len(body)) + req_auth + body, req_auth


def main():
    if len(sys.argv) != 4:
        print(f"usage: {sys.argv[0]} <host> <port> <identity>")
        print(f"example: {sys.argv[0]} tearoam.teagod.tech 1812 a@evil.example.com")
        raise SystemExit(1)

    host = sys.argv[1]
    port = int(sys.argv[2])
    identity = sys.argv[3]

    pkt, req_auth = build_request(7, identity)

    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(20)
    s.sendto(pkt, (host, port))

    data, addr = s.recvfrom(4096)
    code, ident, length = struct.unpack("!BBH", data[:4])
    print(f"[+] response from {addr}: code={code} id={ident} len={length}")

    attrs = parse_attrs(data[20:length])
    for t, v in attrs:
        if t == ATTR_REPLY_MESSAGE:
            try:
                print("[Reply-Message]", v.decode())
            except Exception:
                print("[Reply-Message raw]", v.hex())
        elif t == ATTR_EAP_MESSAGE:
            print("[EAP-Message]", v.hex())
        else:
            print(f"[attr {t}]", v.hex())


if __name__ == "__main__":
    main()