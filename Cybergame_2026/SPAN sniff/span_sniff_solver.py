#!/usr/bin/env python3
"""
CTF Forensics Solver: SPAN sniff
=================================
Phân tích PCAP bắt được qua SPAN port trên corporate switch.
Tìm flag ẩn trong covert channel: HTTP/1.0 vs HTTP/1.1

Kỹ thuật ẩn dữ liệu được dùng:
  - Attacker (192.168.1.69) gửi 296 HTTP requests tới 10.10.10.10:8080
  - Mỗi request dùng HTTP/1.0 hoặc HTTP/1.1
  - HTTP/1.0 = bit 0, HTTP/1.1 = bit 1
  - 296 bits = 37 bytes -> giải mã ra flag ASCII
"""

import struct
import socket
import re
import sys


def read_pcap(filepath):
    """Đọc toàn bộ packets từ file PCAP."""
    packets = []
    with open(filepath, 'rb') as f:
        # Global header (24 bytes)
        magic = f.read(4)
        if magic not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4'):
            raise ValueError("Không phải file PCAP hợp lệ")
        f.read(20)  # bỏ phần còn lại của global header

        while True:
            hdr = f.read(16)
            if len(hdr) < 16:
                break
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack('<IIII', hdr)
            data = f.read(incl_len)
            packets.append((ts_sec, ts_usec, incl_len, data))

    print(f"[+] Đọc được {len(packets)} packets từ {filepath}")
    return packets


def extract_suspicious_traffic(packets):
    """
    Trích xuất các HTTP requests từ traffic đáng ngờ.
    Đặc điểm: 192.168.1.69 -> 10.10.10.10:8080
    Đây là traffic bất thường nhất trong PCAP (~3814 packets, gần 50% tổng số).
    """
    http_requests = []

    for ts, us, il, data in packets:
        if len(data) < 40:
            continue

        # Linux Cooked v2 (SLL2) header = 20 bytes
        proto = struct.unpack('>H', data[0:2])[0]
        if proto != 0x0800:  # chỉ IPv4
            continue

        ip = data[20:]
        if len(ip) < 20:
            continue

        src_ip = socket.inet_ntoa(ip[12:16])
        dst_ip = socket.inet_ntoa(ip[16:20])

        # Chỉ lấy traffic từ IP đáng ngờ
        if src_ip != '192.168.1.69' or dst_ip != '10.10.10.10':
            continue

        # Chỉ TCP
        ihl = (ip[0] & 0xf) * 4
        if ip[9] != 6:
            continue

        tcp = ip[ihl:]
        if len(tcp) < 20:
            continue

        dport = struct.unpack('>H', tcp[2:4])[0]
        if dport != 8080:
            continue

        # Lấy TCP payload
        doff = (tcp[12] >> 4) * 4
        payload = tcp[doff:]
        if not payload:
            continue

        try:
            text = payload.decode('utf-8', errors='replace')
            # Chỉ HTTP request lines
            if any(text.startswith(m + ' ') for m in ['GET', 'POST', 'PUT', 'DELETE', 'PATCH']):
                line1 = text.split('\r\n')[0]
                parts = line1.split(' ')
                if len(parts) >= 3:
                    method  = parts[0]
                    endpoint = parts[1]
                    version = parts[2]  # HTTP/1.0 hoặc HTTP/1.1 <- đây là key!
                    http_requests.append((ts, us, method, endpoint, version))
        except Exception:
            pass

    http_requests.sort(key=lambda x: (x[0], x[1]))
    print(f"[+] Tìm thấy {len(http_requests)} HTTP requests từ 192.168.1.69 -> 10.10.10.10:8080")
    return http_requests


def analyze_versions(http_requests):
    """Phân tích phân bố HTTP version."""
    versions = [v for _, _, _, _, v in http_requests]
    v10 = versions.count('HTTP/1.0')
    v11 = versions.count('HTTP/1.1')
    unique = sorted(set(versions))

    print(f"\n[+] Phân tích HTTP version (covert channel):")
    print(f"    Unique versions: {unique}")
    print(f"    HTTP/1.0: {v10} requests  (= bit 0)")
    print(f"    HTTP/1.1: {v11} requests  (= bit 1)")
    print(f"    Tổng: {len(versions)} bits = {len(versions)//8} bytes")
    return versions


def decode_flag(versions):
    """
    Giải mã flag từ chuỗi HTTP version:
      HTTP/1.0 -> bit 0
      HTTP/1.1 -> bit 1
    Ghép thành bytes (MSB first), decode ASCII.
    """
    bits = ''.join('0' if v == 'HTTP/1.0' else '1' for v in versions)

    # Ghép 8 bit thành 1 byte
    byte_vals = []
    for i in range(0, len(bits) - 7, 8):
        byte_vals.append(int(bits[i:i+8], 2))

    decoded = bytes(byte_vals)

    print(f"\n[+] Bitstream (first 48): {bits[:48]}...")
    print(f"[+] Raw bytes (hex): {decoded.hex()}")

    try:
        text = decoded.decode('ascii', errors='replace')
        print(f"[+] Decoded ASCII: {text}")
    except Exception:
        text = decoded.decode('latin-1', errors='replace')

    # Tìm flag pattern
    flag_match = re.search(
        r'[A-Za-z0-9_\-]{2,10}\{[A-Za-z0-9_!@#$%^&*\-+=.,?/ ]{4,80}\}',
        text
    )
    return text, flag_match


def print_summary(packets, http_requests):
    """In tóm tắt phân tích."""
    # Đếm conversations
    import collections
    ip_pairs = collections.Counter()
    for ts, us, il, data in packets:
        if len(data) < 40: continue
        proto = struct.unpack('>H', data[0:2])[0]
        if proto != 0x0800: continue
        ip = data[20:]
        if len(ip) < 20: continue
        src_ip = socket.inet_ntoa(ip[12:16])
        dst_ip = socket.inet_ntoa(ip[16:20])
        ip_pairs[(src_ip, dst_ip)] += 1

    print("\n[+] Top IP conversations:")
    for (s, d), c in ip_pairs.most_common(5):
        marker = " <-- ĐÁNG NGỜ" if '192.168.1.69' in [s, d] and '10.10.10.10' in [s, d] else ""
        print(f"    {s} -> {d}: {c} packets{marker}")


def main(pcap_file='network.pcap'):
    print("=" * 60)
    print("  CTF FORENSICS SOLVER: SPAN sniff")
    print("=" * 60)

    # Bước 1: Đọc PCAP
    packets = read_pcap(pcap_file)

    # Bước 2: Tóm tắt traffic
    print_summary(packets, [])

    # Bước 3: Trích xuất traffic đáng ngờ
    print("\n[+] Phân tích traffic 192.168.1.69 <-> 10.10.10.10...")
    http_requests = extract_suspicious_traffic(packets)

    # Bước 4: Phân tích HTTP version
    versions = analyze_versions(http_requests)

    # Bước 5: Giải mã flag
    print("\n[+] Giải mã covert channel (HTTP version -> binary)...")
    text, flag_match = decode_flag(versions)

    # Bước 6: Hiển thị kết quả
    print("\n" + "=" * 60)
    if flag_match:
        print(f"  *** FLAG: {flag_match.group()} ***")
    else:
        print(f"  Decoded text: {text.strip()}")
        print("  (Không tìm thấy flag pattern chuẩn)")
    print("=" * 60)

    return flag_match.group() if flag_match else text.strip()


if __name__ == '__main__':
    pcap = sys.argv[1] if len(sys.argv) > 1 else 'network.pcap'
    main(pcap)
