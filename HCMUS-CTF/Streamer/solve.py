#!/usr/bin/env python3
import os
import socket
from collections import Counter, defaultdict

import dpkt


PCAP = "stream.pcapng"
CLIENT_FLOW = ("127.0.0.1", 61571, "127.0.0.1", 1935)
HANDSHAKE_SIZE = 1 + 1536 + 1536


def u24be(data):
    return int.from_bytes(data, "big")


def p24be(n):
    return int(n).to_bytes(3, "big")


def reassemble_tcp_payload(path, wanted):
    segments = {}
    with open(path, "rb") as f:
        for _ts, buf in dpkt.pcapng.Reader(f):
            # The capture uses a loopback/null link-layer header. The first
            # four bytes are the address family; IPv4 starts after that.
            try:
                ip = dpkt.ip.IP(buf[4:])
            except Exception:
                continue
            if not isinstance(ip.data, dpkt.tcp.TCP):
                continue

            tcp = ip.data
            if not tcp.data:
                continue
            flow = (socket.inet_ntoa(ip.src), tcp.sport, socket.inet_ntoa(ip.dst), tcp.dport)
            if flow == wanted:
                segments.setdefault(tcp.seq, bytes(tcp.data))

    out = bytearray()
    cur = None
    for seq, data in sorted(segments.items()):
        if cur is None:
            cur = seq
        if seq + len(data) <= cur:
            continue
        if seq > cur:
            out.extend(b"\x00" * (seq - cur))
            cur = seq
        off = cur - seq
        out.extend(data[off:])
        cur += len(data) - off
    return bytes(out)


def parse_rtmp_messages(data, offset):
    chunk_size = 128
    state = {}
    partial = {}
    pos = offset

    while pos < len(data):
        first = data[pos]
        pos += 1
        fmt = first >> 6
        csid = first & 0x3F
        if csid == 0:
            csid = data[pos] + 64
            pos += 1
        elif csid == 1:
            csid = data[pos] + (data[pos + 1] << 8) + 64
            pos += 2

        previous = state.get(csid, {})
        timestamp = previous.get("timestamp", 0)
        timestamp_delta = previous.get("timestamp_delta", 0)
        msg_len = previous.get("msg_len")
        type_id = previous.get("type_id")
        stream_id = previous.get("stream_id", 0)

        if fmt == 0:
            timestamp = u24be(data[pos : pos + 3])
            msg_len = u24be(data[pos + 3 : pos + 6])
            type_id = data[pos + 6]
            stream_id = int.from_bytes(data[pos + 7 : pos + 11], "little")
            pos += 11
            timestamp_delta = 0
            partial[csid] = bytearray()
        elif fmt == 1:
            timestamp_delta = u24be(data[pos : pos + 3])
            timestamp = timestamp + timestamp_delta
            msg_len = u24be(data[pos + 3 : pos + 6])
            type_id = data[pos + 6]
            pos += 7
            partial[csid] = bytearray()
        elif fmt == 2:
            timestamp_delta = u24be(data[pos : pos + 3])
            timestamp = timestamp + timestamp_delta
            pos += 3
            partial[csid] = bytearray()
        elif csid not in partial:
            partial[csid] = bytearray()

        if timestamp == 0xFFFFFF:
            timestamp = int.from_bytes(data[pos : pos + 4], "big")
            pos += 4

        if msg_len is None or type_id is None:
            raise ValueError(f"incomplete RTMP state for chunk stream {csid}")

        buf = partial[csid]
        take = min(chunk_size, msg_len - len(buf))
        buf.extend(data[pos : pos + take])
        pos += take

        state[csid] = {
            "timestamp": timestamp,
            "timestamp_delta": timestamp_delta,
            "msg_len": msg_len,
            "type_id": type_id,
            "stream_id": stream_id,
        }

        if len(buf) == msg_len:
            payload = bytes(buf)
            partial[csid] = bytearray()
            if type_id == 1 and msg_len == 4:
                chunk_size = int.from_bytes(payload, "big")
            yield timestamp, type_id, stream_id, payload


def flv_tag(type_id, timestamp, payload):
    timestamp &= 0xFFFFFFFF
    return b"".join(
        [
            bytes([type_id]),
            p24be(len(payload)),
            p24be(timestamp & 0xFFFFFF),
            bytes([(timestamp >> 24) & 0xFF]),
            b"\x00\x00\x00",
            payload,
            (11 + len(payload)).to_bytes(4, "big"),
        ]
    )


def main():
    payload = reassemble_tcp_payload(PCAP, CLIENT_FLOW)
    print(f"reassembled client payload: {len(payload)} bytes")

    messages = list(parse_rtmp_messages(payload, HANDSHAKE_SIZE))
    counts = Counter(type_id for _timestamp, type_id, _stream_id, _payload in messages)
    print(f"RTMP messages: {len(messages)}")
    print(f"message types: {dict(sorted(counts.items()))}")

    flv = bytearray(b"FLV\x01\x05\x00\x00\x00\x09\x00\x00\x00\x00")
    for timestamp, type_id, _stream_id, msg_payload in messages:
        if type_id in (8, 9, 18):
            flv.extend(flv_tag(type_id, timestamp, msg_payload))

    out = "stream.flv"
    with open(out, "wb") as f:
        f.write(flv)
    print(f"wrote {out}: {len(flv)} bytes")


if __name__ == "__main__":
    main()
