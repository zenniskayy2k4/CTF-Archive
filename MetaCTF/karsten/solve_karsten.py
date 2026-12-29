#!/usr/bin/env python3
import argparse
import hashlib
import ipaddress
import os
import shutil
import struct
import sys
import tempfile
import zipfile
from collections import defaultdict

MASK = (1 << 64) - 1
PHI = 0x9E3779B97F4A7C15
M1 = (-4658895280553007687) & MASK
M2 = (-7723592293110705685) & MASK
M3 = (-3335678366873096957) & MASK

SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16"
)

CONFIG_OFFSETS = [0x5DBEBC, 0x5DBF1C]
CONFIG_KEY_SEED = b"Chrome Updater v117.0.5938.132"
MAGIC = b"SKILCFG1"


def rol64(x, n):
    n &= 63
    return ((x << n) & MASK) | (x >> ((64 - n) & 63))


def sub64(x):
    y = 0
    for i in range(8):
        y |= SBOX[(x >> (8 * i)) & 0xFF] << (8 * i)
    return y & MASK


def mix64(x):
    x &= MASK
    x ^= x >> 30
    x = (x * M1) & MASK
    x ^= x >> 27
    x = (x * M2) & MASK
    x ^= x >> 31
    return x & MASK


def round_f(a, b):
    x = (a + b) & MASK
    x = sub64(x)
    x ^= rol64(x, 17) ^ rol64(x, 43)
    x = (x * M3) & MASK
    x ^= x >> 29
    return x & MASK


def read64be(buf, off=0):
    return int.from_bytes(buf[off:off + 8], "big")


def write64be(x):
    return (x & MASK).to_bytes(8, "big")


def key_schedule(key):
    if len(key) != 16:
        raise ValueError("key must be 16 bytes")
    a = read64be(key, 0)
    b = read64be(key, 8)
    x = a ^ PHI
    sched = []
    for i in range(20):
        x = (x + (PHI ^ rol64(b, i))) & MASK
        sched.append(mix64(x))
    return sched


def decrypt_block(block, sched):
    a = read64be(block, 0)
    b = read64be(block, 8)
    for k in reversed(sched):
        a, b = b ^ round_f(a, k), a
    return write64be(a) + write64be(b)


def decrypt(data, key, unpad=True):
    if len(data) % 16 != 0:
        raise ValueError("ciphertext not block-aligned")
    sched = key_schedule(key)
    out = b"".join(decrypt_block(data[i:i + 16], sched) for i in range(0, len(data), 16))
    if not unpad:
        return out
    pad = out[-1]
    if not (1 <= pad <= 16) or out[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS7 padding")
    return out[:-pad]


def load_inputs(path):
    temp = None
    if os.path.isdir(path):
        root = path
    else:
        temp = tempfile.mkdtemp(prefix="karsten_")
        with zipfile.ZipFile(path) as zf:
            zf.extractall(temp)
        root = temp
    dmp = os.path.join(root, "Chrome.DMP")
    pcap = os.path.join(root, "network.pcapng")
    if not os.path.exists(dmp) or not os.path.exists(pcap):
        raise FileNotFoundError("Need Chrome.DMP and network.pcapng")
    return root, dmp, pcap, temp


def recover_config(dmp_path):
    dump = open(dmp_path, "rb").read()
    cfg_decrypt_key = hashlib.md5(CONFIG_KEY_SEED).digest()
    for off in CONFIG_OFFSETS:
        blob = dump[off:off + 48]
        if len(blob) != 48:
            continue
        try:
            pt = decrypt(blob, cfg_decrypt_key, unpad=True)
        except Exception:
            continue
        if pt.startswith(MAGIC):
            exfil_key = pt[8:24]
            port = struct.unpack_from("<I", pt, 24)[0]
            host_len = pt[28]
            host = pt[29:29 + host_len].decode("ascii")
            return {
                "offset": off,
                "config_ciphertext": blob,
                "config_plaintext": pt,
                "config_decrypt_key": cfg_decrypt_key,
                "exfil_key": exfil_key,
                "host": host,
                "port": port,
            }
    raise RuntimeError("Could not recover config at known offsets")


def parse_pcapng_tcp_payloads(pcap_path):
    data = open(pcap_path, "rb").read()
    off = 0
    streams = defaultdict(list)
    while off + 12 <= len(data):
        block_type, block_len = struct.unpack_from("<II", data, off)
        if block_len < 12 or off + block_len > len(data):
            break
        body_off = off + 8
        if block_type == 0x00000006 and body_off + 20 <= off + block_len:
            _iface, _tshi, _tslo, caplen, _pktlen = struct.unpack_from("<IIIII", data, body_off)
            pkt = data[body_off + 20:body_off + 20 + caplen]
            if len(pkt) >= 54:
                eth_type = struct.unpack_from("!H", pkt, 12)[0]
                if eth_type == 0x0800:
                    ip_off = 14
                    ver_ihl = pkt[ip_off]
                    ihl = (ver_ihl & 0x0F) * 4
                    proto = pkt[ip_off + 9]
                    if proto == 6 and len(pkt) >= ip_off + ihl + 20:
                        total_len = struct.unpack_from("!H", pkt, ip_off + 2)[0]
                        src_ip = str(ipaddress.ip_address(pkt[ip_off + 12:ip_off + 16]))
                        dst_ip = str(ipaddress.ip_address(pkt[ip_off + 16:ip_off + 20]))
                        tcp_off = ip_off + ihl
                        src_port, dst_port, seq = struct.unpack_from("!HHI", pkt, tcp_off)
                        data_off = ((pkt[tcp_off + 12] >> 4) & 0x0F) * 4
                        payload_off = tcp_off + data_off
                        payload_end = min(ip_off + total_len, len(pkt))
                        payload = pkt[payload_off:payload_end]
                        if payload:
                            streams[(src_ip, src_port, dst_ip, dst_port)].append((seq, payload))
        off += block_len
    return streams


def reassemble(chunks):
    chunks = sorted(chunks)
    out = bytearray()
    base = None
    end_seq = None
    for seq, payload in chunks:
        if base is None:
            base = seq
            end_seq = seq
        rel = seq - base
        if rel < 0:
            continue
        if rel > len(out):
            out.extend(b"\x00" * (rel - len(out)))
        overlap = len(out) - rel
        if overlap < len(payload):
            out.extend(payload[overlap:])
    return bytes(out)


def find_exfil_payload(pcap_path, host, port):
    streams = parse_pcapng_tcp_payloads(pcap_path)
    candidates = []
    for (src, sport, dst, dport), chunks in streams.items():
        if dst == host and dport == port:
            payload = reassemble(chunks)
            candidates.append((src, sport, dst, dport, payload))
    if not candidates:
        raise RuntimeError(f"No TCP payload stream to {host}:{port}")
    candidates.sort(key=lambda x: len(x[4]), reverse=True)
    return candidates[0]


def main():
    ap = argparse.ArgumentParser(description="Solve Karsten forensic CTF")
    ap.add_argument("path", help="karsten.zip or extracted directory containing Chrome.DMP and network.pcapng")
    args = ap.parse_args()

    root, dmp, pcap, temp = load_inputs(args.path)
    try:
        cfg = recover_config(dmp)
        print(f"[+] Config offset: 0x{cfg['offset']:x}")
        print(f"[+] Config decrypt key MD5: {cfg['config_decrypt_key'].hex()}")
        print(f"[+] Exfil destination: {cfg['host']}:{cfg['port']}")
        print(f"[+] Exfil encryption key: {cfg['exfil_key'].hex()}")
        src, sport, dst, dport, exfil_ct = find_exfil_payload(pcap, cfg["host"], cfg["port"])
        print(f"[+] Found TCP stream: {src}:{sport} -> {dst}:{dport}, {len(exfil_ct)} bytes")
        print(f"[+] Exfil ciphertext: {exfil_ct.hex()}")
        secret = decrypt(exfil_ct, cfg["exfil_key"], unpad=True)
        print(f"[+] What left the building: {secret.decode('utf-8', 'replace')}")
    finally:
        if temp:
            shutil.rmtree(temp)


if __name__ == "__main__":
    main()
