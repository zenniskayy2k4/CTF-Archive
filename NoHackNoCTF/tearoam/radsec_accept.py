#!/usr/bin/env python3
import argparse
import hashlib
import hmac
import os
import socket
import ssl
import struct

RADSEC_SECRET = b"radsec"

ACCESS_REQUEST = 1
ACCESS_ACCEPT = 2

ATTR_USER_NAME = 1
ATTR_REPLY_MESSAGE = 18
ATTR_PROXY_STATE = 33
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
        out.append((t, data[i + 2:i + l], data[i:i + l]))
        i += l
    return out


def build_accept(identifier, req_auth, req_attrs):
    proxy_states = [raw for t, v, raw in req_attrs if t == ATTR_PROXY_STATE]

    eap_id = 1
    eaps = [v for t, v, raw in req_attrs if t == ATTR_EAP_MESSAGE]
    if eaps and len(eaps[0]) >= 2:
        eap_id = eaps[0][1]

    # EAP-Success: Code=3, Id=same, Length=4
    eap_success = bytes([3, eap_id, 0, 4])

    body = b"".join(proxy_states)
    body += attr(ATTR_EAP_MESSAGE, eap_success)
    body += attr(ATTR_REPLY_MESSAGE, b"ok")
    body += attr(ATTR_MESSAGE_AUTHENTICATOR, b"\x00" * 16)

    length = 20 + len(body)

    # Message-Authenticator for replies uses Request Authenticator in the header.
    ma = hmac.new(
        RADSEC_SECRET,
        struct.pack("!BBH", ACCESS_ACCEPT, identifier, length) + req_auth + body,
        hashlib.md5,
    ).digest()

    body = body[:-16] + ma
    length = 20 + len(body)

    # Normal RADIUS response authenticator.
    resp_auth = hashlib.md5(
        struct.pack("!BBH", ACCESS_ACCEPT, identifier, length)
        + req_auth
        + body
        + RADSEC_SECRET
    ).digest()

    return struct.pack("!BBH", ACCESS_ACCEPT, identifier, length) + resp_auth + body


def handle(conn):
    while True:
        hdr = conn.recv(4)
        if not hdr:
            return
        if len(hdr) < 4:
            return

        code, identifier, length = struct.unpack("!BBH", hdr)
        rest = b""
        while len(rest) < length - 4:
            chunk = conn.recv(length - 4 - len(rest))
            if not chunk:
                return
            rest += chunk

        pkt = hdr + rest
        req_auth = pkt[4:20]
        req_attrs = parse_attrs(pkt[20:])

        username = b"".join(v for t, v, raw in req_attrs if t == ATTR_USER_NAME)
        print(f"[+] got RADIUS code={code} id={identifier} user={username!r}")

        if code == ACCESS_REQUEST:
            resp = build_accept(identifier, req_auth, req_attrs)
            conn.sendall(resp)
            print("[+] sent Access-Accept")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--listen", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=2083)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    args = ap.parse_args()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(args.cert, args.key)

    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((args.listen, args.port))
    s.listen(20)
    print(f"[+] RadSec TLS listening on {args.listen}:{args.port}")

    while True:
        c, a = s.accept()
        print("[+] TCP from", a)
        try:
            tls = ctx.wrap_socket(c, server_side=True)
            handle(tls)
        except Exception as e:
            print("[-]", repr(e))
        finally:
            try:
                c.close()
            except Exception:
                pass


if __name__ == "__main__":
    main()