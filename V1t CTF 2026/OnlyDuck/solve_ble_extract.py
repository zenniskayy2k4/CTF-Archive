#!/usr/bin/env python3
from pathlib import Path
import struct, base64, json

PCAP = Path('capture.pcapng')
if not PCAP.exists():
    PCAP = Path('/mnt/data/capture.pcapng')

p = PCAP.read_bytes()
off = 0
pkts = []
while off + 12 <= len(p):
    btype, blen = struct.unpack_from('<II', p, off)
    if blen < 12 or off + blen > len(p):
        break
    if btype == 6:  # Enhanced Packet Block
        body = p[off + 8:off + blen - 4]
        iid, ts_hi, ts_lo, caplen, origlen = struct.unpack_from('<IIIII', body, 0)
        data = body[20:20 + caplen]
        pkts.append(data)
    off += blen

def adv_fields(data):
    i = 0
    while i < len(data):
        ln = data[i]
        if ln == 0 or i + 1 + ln > len(data):
            break
        yield data[i + 1], data[i + 2:i + 1 + ln]
        i += 1 + ln

print(f'[*] packets: {len(pkts)}')

for idx, d in enumerate(pkts):
    if d[:4].hex() != 'd6be898e':
        continue
    pdu_type = d[4] & 0x0f
    ln = d[5] & 0x3f
    pl = d[6:6 + ln]
    if pdu_type == 4 and len(pl) >= 6:  # SCAN_RSP
        advA = pl[:6]
        ad = pl[6:]
        fields = list(adv_fields(ad))
        name = None
        uuid = None
        for t, v in fields:
            if t in (8, 9):
                name = v.decode(errors='replace')
            if t == 7:
                uuid = v.hex()
        if name == 'DUCK_BLE':
            print(f'[+] DUCK_BLE scan response at packet {idx}')
            print(f'    advertiser(raw little-endian) = {advA.hex()}')
            print(f'    service UUID bytes           = {uuid}')
    elif pdu_type == 5 and len(pl) >= 34:  # CONNECT_IND
        initA, advA, aa = pl[:6], pl[6:12], pl[12:16]
        if advA.hex() == '5da073c3dc24':
            print(f'[+] connection at packet {idx}: access_address={aa.hex()} initA={initA.hex()}')

last_read_req = {}
for idx, d in enumerate(pkts):
    aa = d[:4].hex()
    if aa not in {'4dca4cf4', '5aa13913'}:
        continue
    hdr = d[4]
    llid = hdr & 3
    ln = d[5]
    pl = d[6:6 + ln]
    if llid != 2 or len(pl) < 4:
        continue
    l2len, cid = struct.unpack_from('<HH', pl, 0)
    if cid != 4:
        continue
    att = pl[4:4 + l2len]
    if not att:
        continue
    op = att[0]
    if op == 0x0a and len(att) >= 3:
        handle = struct.unpack_from('<H', att, 1)[0]
        last_read_req[aa] = handle
        print(f'[>] {aa} READ handle=0x{handle:04x}')
    elif op == 0x0b:
        h = last_read_req.get(aa)
        val = att[1:]
        print(f'[<] {aa} READ_RSP for handle=0x{h:04x} len={len(val)} value={val.hex()}')
        if h == 0x000c:
            meta = json.loads(val.decode())
            print(f'    meta = {meta}')
            print(f'    b64 decoded secret = {base64.b64decode(meta["b64"])}')
        if h == 0x0012 and len(val) > 32:
            Path('vault_blob.bin').write_bytes(val)
            print('    wrote vault_blob.bin')
    elif op == 0x12 and len(att) >= 3:
        handle = struct.unpack_from('<H', att, 1)[0]
        val = att[3:]
        print(f'[>] {aa} WRITE handle=0x{handle:04x} len={len(val)} value={val.hex()}')
