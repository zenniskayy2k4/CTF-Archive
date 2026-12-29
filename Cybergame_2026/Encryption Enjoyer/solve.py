#!/usr/bin/env python3
"""
Miscrypto - Encryption Enjoyer | CTF Solve Script
==================================================
Tác giả: solver
Mô tả  : 2 lớp giải mã để phục hồi file gốc từ "encrypted"
          Layer 1 → XOR 10-byte key (tìm bằng frequency analysis)
          Layer 2 → Phân tích PE, XOR 7-byte key trong .rdata

Usage:
    python3 solve.py encrypted
    python3 solve.py encrypted --flag-only
"""

import sys, os
import struct
from collections import Counter


# ─────────────────────────────────────────────────────────
# LAYER 1: Giải mã file encrypted → PE executable
# ─────────────────────────────────────────────────────────

def find_xor_keylen(data, max_len=32, threshold=0.30):
    """
    Tìm độ dài key XOR bằng autocorrelation.
    Nếu byte[i] == byte[i + key_len] với tỉ lệ cao → đó là key_len.
    """
    candidates = []
    for kl in range(1, max_len + 1):
        matches = sum(data[i] == data[i + kl] for i in range(len(data) - kl))
        ratio = matches / (len(data) - kl)
        if ratio > threshold:
            candidates.append((kl, ratio))
    # Trả về key_len có ratio cao nhất
    return max(candidates, key=lambda x: x[1])[0] if candidates else None


def recover_xor_key(data, key_len):
    """
    Với mỗi vị trí mod key_len, byte xuất hiện nhiều nhất chính là key[pos].
    Nếu key có chu kỳ ngắn hơn (ví dụ detect 20 nhưng nửa sau == nửa trước),
    rút gọn về chu kỳ thực.
    """
    key = bytes(
        Counter([data[i] for i in range(pos, len(data), key_len)]).most_common(1)[0][0]
        for pos in range(key_len)
    )
    # Dedup: kiểm tra key có chu kỳ ngắn hơn không
    for period in range(1, key_len):
        if key_len % period == 0 and key[:period] * (key_len // period) == key:
            return key[:period]
    return key


def layer1_decrypt(data):
    print("[*] === LAYER 1: Tìm key XOR vòng ngoài ===")
    key_len = find_xor_keylen(data)
    print(f"    Độ dài key phát hiện (raw): {key_len} bytes")

    key = recover_xor_key(data, key_len)
    print(f"    Key sau dedup: {len(key)} bytes")
    print(f"    Key (hex): {key.hex()}")

    decrypted = bytes(data[i] ^ key[i % len(key)] for i in range(len(data)))

    # Xác nhận MZ header
    if decrypted[:2] == b'MZ':
        print(f"    [+] Xác nhận: MZ header → Windows PE executable")
    else:
        print(f"    [!] Cảnh báo: không thấy MZ header, có thể key sai")

    return decrypted


# ─────────────────────────────────────────────────────────
# LAYER 2: Parse PE → tìm flag trong .data
# ─────────────────────────────────────────────────────────

def parse_pe_sections(data):
    """
    Đọc bảng section của PE, trả về dict { tên: (raw_offset, raw_size) }
    """
    e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
    num_sections  = struct.unpack_from('<H', data, e_lfanew + 6)[0]
    opt_hdr_size  = struct.unpack_from('<H', data, e_lfanew + 20)[0]
    sec_tbl_off   = e_lfanew + 24 + opt_hdr_size

    sections = {}
    for i in range(num_sections):
        off  = sec_tbl_off + i * 40
        name = data[off:off + 8].rstrip(b'\x00').decode('ascii', errors='replace')
        raw_size = struct.unpack_from('<I', data, off + 16)[0]
        raw_off  = struct.unpack_from('<I', data, off + 20)[0]
        sections[name] = (raw_off, raw_size)
    return sections


def layer2_decrypt(pe_data):
    """
    Từ PE executable, trích xuất flag.

    Logic (reverse từ assembly tại 0x140002868):
      - Vòng lặp 0x29 = 41 lần
      - Mỗi bước: data_section[i] ^= key_rdata[i % 7]
      - Key 7 byte nằm tại offset 0x76 trong .rdata
      - Cipher 41 byte nằm ở đầu .data
    """
    print("\n[*] === LAYER 2: Trích xuất flag từ PE ===")

    sections = parse_pe_sections(pe_data)
    print(f"    Sections tìm được: {list(sections.keys())}")

    rdata_off, _ = sections['.rdata']
    data_off,  _ = sections['.data']

    # Key 7 bytes tại offset 0x76 trong .rdata
    # (VA 0x140004076 → file offset = rdata_off + 0x76)
    KEY_RDATA_OFFSET = 0x76
    key = pe_data[rdata_off + KEY_RDATA_OFFSET : rdata_off + KEY_RDATA_OFFSET + 7]
    print(f"    Key nội tại PE (hex): {key.hex()}")
    print(f"    Key (ASCII): {key!r}")

    # Cipher 41 bytes ở đầu .data
    FLAG_LEN = 0x29   # 41 bytes
    enc_flag = pe_data[data_off : data_off + FLAG_LEN]
    print(f"    Encrypted flag (hex): {enc_flag.hex()}")

    # XOR giải mã
    flag = bytes(enc_flag[i] ^ key[i % 7] for i in range(FLAG_LEN))
    return flag.decode('ascii', errors='replace')


# ─────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────

def main():
    flag_only = '--flag-only' in sys.argv
    args = [a for a in sys.argv[1:] if not a.startswith('--')]

    if not args:
        print(f"Usage: python3 {sys.argv[0]} <encrypted_file> [--flag-only]")
        sys.exit(1)

    infile = args[0]
    try:
        raw = open(infile, 'rb').read()
    except FileNotFoundError:
        print(f"[!] Không tìm thấy file: {infile}")
        sys.exit(1)

    if flag_only:
        pe = layer1_decrypt(raw)
        flag = layer2_decrypt(pe)
        print(f"\n{flag}")
        return

    print(f"[*] Đọc file: {infile}  ({len(raw)} bytes)")
    print()

    # Layer 1
    pe_data = layer1_decrypt(raw)

    # Lưu PE
    out_pe = os.path.join(os.path.dirname(os.path.abspath(infile)),
                          os.path.basename(infile) + '_decrypted.exe')
    try:
        open(out_pe, 'wb').write(pe_data)
        print(f"    Đã lưu PE: {out_pe}")
    except OSError:
        print("    (Không thể lưu PE ra disk – bỏ qua)")

    # Layer 2
    flag = layer2_decrypt(pe_data)

    print()
    print("=" * 50)
    print(f"  FLAG: {flag}")
    print("=" * 50)


if __name__ == '__main__':
    main()