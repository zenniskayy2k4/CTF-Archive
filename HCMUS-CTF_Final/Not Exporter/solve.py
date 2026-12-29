#!/usr/bin/env python3
import gzip
import os
import re
import socket
import struct
import sys
from collections import defaultdict

PATTERN = [1, 1, 2, 1, 2]  # learned from the known prefix HCMUS-CTF{


def parse_pcap(path):
    data = open(path, 'rb').read()
    if len(data) < 24:
        raise SystemExit('bad pcap')
    if data[:4] == b'\xd4\xc3\xb2\xa1':
        endian = '<'
    elif data[:4] == b'\xa1\xb2\xc3\xd4':
        endian = '>'
    else:
        raise SystemExit('unsupported pcap magic')
    off = 24
    pktno = 0
    while off + 16 <= len(data):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + 'IIII', data[off:off+16])
        off += 16
        if off + incl_len > len(data):
            # pcap is cut in the middle of the final packet
            break
        pkt = data[off:off+incl_len]
        off += incl_len
        pktno += 1
        yield pktno, ts_sec + ts_usec / 1_000_000, pkt


def tcp_packets(path):
    for pktno, ts, pkt in parse_pcap(path):
        if len(pkt) < 14 or pkt[12:14] != b'\x08\x00':
            continue
        ip = pkt[14:]
        if len(ip) < 20:
            continue
        ihl = (ip[0] & 0x0f) * 4
        if len(ip) < ihl + 20 or ip[9] != 6:
            continue
        src = socket.inet_ntoa(ip[12:16])
        dst = socket.inet_ntoa(ip[16:20])
        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue
        sport, dport, seq, ack, off_flags = struct.unpack('!HHIIH', tcp[:14])
        doff = (off_flags >> 12) * 4
        yield pktno, ts, src, sport, dst, dport, seq, tcp[doff:]


def reassemble(pkts, src, sport, dst, dport):
    segs = [(seq, pktno, payload) for pktno, ts, s, sp, d, dp, seq, payload in pkts
            if s == src and sp == sport and d == dst and dp == dport and payload]
    segs.sort(key=lambda x: (x[0], x[1]))
    out = bytearray()
    cur = None
    for seq, pktno, payload in segs:
        if cur is None:
            cur = seq
        if seq < cur:
            overlap = cur - seq
            if overlap >= len(payload):
                continue
            payload = payload[overlap:]
            seq = cur
        if seq > cur:
            out.extend(b'\x00' * min(seq - cur, 1_000_000))
            cur = seq
        out.extend(payload)
        cur += len(payload)
    return bytes(out)


def dechunk(body):
    out = bytearray()
    pos = 0
    while True:
        j = body.find(b'\r\n', pos)
        if j < 0:
            return bytes(out)
        try:
            n = int(body[pos:j].split(b';', 1)[0], 16)
        except ValueError:
            return bytes(out)
        pos = j + 2
        if n == 0:
            return bytes(out)
        out.extend(body[pos:pos+n])
        pos += n + 2


def decode_http_response(resp):
    if b'\r\n\r\n' not in resp:
        return None
    head, body = resp.split(b'\r\n\r\n', 1)
    headers = {}
    for line in head.split(b'\r\n')[1:]:
        if b':' in line:
            k, v = line.split(b':', 1)
            headers[k.lower().strip()] = v.strip().lower()
    if headers.get(b'transfer-encoding') == b'chunked':
        body = dechunk(body)
    if headers.get(b'content-encoding') == b'gzip':
        try:
            body = gzip.decompress(body)
        except Exception:
            return None
    return body


def get_raw_metric(path):
    convs = defaultdict(list)
    starts = {}
    for p in tcp_packets(path):
        pktno, ts, src, sport, dst, dport, seq, payload = p
        if sport == 9100 or dport == 9100:
            key = tuple(sorted([(src, sport), (dst, dport)]))
            convs[key].append(p)
            starts.setdefault(key, ts)
    chars = []
    for key in sorted(convs, key=lambda k: starts[k]):
        a, b = key
        if a[1] == 9100:
            server, client = a, b
        elif b[1] == 9100:
            server, client = b, a
        else:
            continue
        resp = reassemble(convs[key], server[0], server[1], client[0], client[1])
        body = decode_http_response(resp)
        if not body:
            continue
        m = re.search(rb'^go_memstats_other_sys_bytes\s+(\d+)\s*$', body, re.M)
        if m:
            v = int(m.group(1))
            if 32 <= v < 127:
                chars.append(chr(v))
    return ''.join(chars)


def levenshtein_banded(a, b, band=10):
    if abs(len(a) - len(b)) > band:
        return 9999
    prev = {j: j for j in range(min(len(b), band) + 1)}
    for i, ca in enumerate(a, 1):
        cur = {}
        for j in range(max(0, i - band), min(len(b), i + band) + 1):
            vals = []
            if j in prev:
                vals.append(prev[j] + 1)
            if j - 1 in cur:
                vals.append(cur[j-1] + 1)
            if j and (j - 1) in prev:
                vals.append(prev[j-1] + (ca != b[j-1]))
            cur[j] = min(vals) if vals else 9999
        prev = cur
    return prev.get(len(b), 9999)


def expand_candidate(flag):
    return ''.join(ch * PATTERN[i % len(PATTERN)] for i, ch in enumerate(flag))


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else 'capture.pcap'
    raw = get_raw_metric(path)
    print(f'[+] raw length: {len(raw)}')
    print(f'[+] raw head: {raw[:140]}...')

    # Split at clear flag starts in the observed samples.
    starts = [m.start() for m in re.finditer('H', raw)]
    segs = [raw[a:b] for a, b in zip(starts, starts[1:] + [len(raw)])]
    complete = [s for s in segs if len(s) >= 80]
    print('[+] complete-ish segments:', [len(s) for s in complete])

    # Skeleton observed from the traffic: a stretched version of
    # such_a_vulnerabl3_m3tr1cs.  Brute force only the stretch counts.
    best = []
    for U in range(8, 12):
        for C in range(4, 7):
            for A in range(4, 7):
                for V in range(4, 7):
                    for R in range(3, 6):
                        for S in range(4, 8):
                            flag = (
                                'HCMUS-CTF{' + 's' + 'u' * U + 'c' * C + 'h_' +
                                'a' * A + '_' + 'v' * V + 'uln' + 'e' +
                                'r' * R + 'abl3_m3tr1c' + 's' * S + '}'
                            )
                            expanded = expand_candidate(flag)
                            dists = [levenshtein_banded(expanded, seg) for seg in complete[1:6]]
                            best.append((sum(dists), dists, flag, expanded))
    best.sort(key=lambda x: (x[0], max(x[1]), len(x[2])))

    score, dists, flag, expanded = best[0]
    print('[+] best score:', score, 'dists:', dists)
    print('[+] reconstructed flag:')
    print(flag)
    print('[+] expanded form expected by the 5s scrape pattern:')
    print(expanded)

if __name__ == '__main__':
    main()
