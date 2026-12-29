#!/usr/bin/env python3
from pathlib import Path
import argparse
import re
import sys

try:
    from Crypto.Cipher import AES
except ImportError:
    print('[!] Missing pycryptodome. Install with: python -m pip install pycryptodome', file=sys.stderr)
    raise

STR_RECORDS = 0x37
STR_REC_SIZE = 258

def aes_ecb_dec(key: bytes, data: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError('AES-256 key must be 32 bytes')
    if len(data) % 16:
        raise ValueError('ciphertext size must be multiple of 16')
    return AES.new(key, AES.MODE_ECB).decrypt(data)

def printable(x: bytes) -> str:
    x = x.rstrip(b'\x00')
    # Try UTF-16LE first if it looks wide.
    if len(x) >= 4 and x[1::2].count(0) > len(x) // 4:
        try:
            return x.decode('utf-16le').rstrip('\x00')
        except UnicodeDecodeError:
            pass
    for enc in ('utf-8', 'latin-1'):
        try:
            return x.decode(enc).rstrip('\x00')
        except UnicodeDecodeError:
            pass
    return repr(x)

def dump_strings(data: bytes, out_path: Path, min_len: int = 5):
    lines = []
    for m in re.finditer(rb'[ -~]{%d,}' % min_len, data):
        lines.append(f'{m.start():08x}: {m.group().decode(errors="replace")}')
    out_path.write_text('\n'.join(lines), encoding='utf-8', errors='replace')
    return lines

def find_flags(label: str, data: bytes):
    pats = [rb'CSCV\{[^}\r\n]{1,200}\}', rb'CSCV2025\{[^}\r\n]{1,200}\}', rb'flag\{[^}\r\n]{1,200}\}']
    found = []
    for p in pats:
        found += re.findall(p, data, flags=re.I)
    if found:
        print(f'[+] possible flag(s) in {label}:')
        for f in sorted(set(found)):
            print('    ' + f.decode(errors='replace'))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('assets_dir', help='folder produced by ida_dump_vicious_assets.py')
    ap.add_argument('--intercepted', help='optional path to intercepted.bin')
    args = ap.parse_args()
    d = Path(args.assets_dir)
    out_dir = d / 'decrypted'
    out_dir.mkdir(exist_ok=True)

    str_key = (d / 'str_key.bin').read_bytes()
    table = (d / 'str_table.bin').read_bytes()

    lines = []
    decrypted_by_id = {}
    for idx in range(STR_RECORDS):
        rec = table[idx * STR_REC_SIZE:(idx + 1) * STR_REC_SIZE]
        sid = rec[0]
        slen = rec[257]
        clen = ((slen + 15) // 16) * 16
        if slen == 0 or clen == 0:
            continue
        ct = rec[1:1+clen]
        if len(ct) != clen:
            continue
        pt = aes_ecb_dec(str_key, ct)[:slen]
        decrypted_by_id[sid] = pt
        lines.append(f'0x{sid:02x}\tlen={slen:03d}\t{printable(pt)}')
    (out_dir / 'decrypted_strings.txt').write_text('\n'.join(lines), encoding='utf-8', errors='replace')
    print('[+] wrote', out_dir / 'decrypted_strings.txt')
    for line in lines:
        print(line)

    stage_key = (d / 'stage_key.bin').read_bytes()
    stage2 = aes_ecb_dec(stage_key, (d / 'stage2_ct.bin').read_bytes())
    (out_dir / 'stage2_decrypted.bin').write_bytes(stage2)
    dump_strings(stage2, out_dir / 'stage2_strings.txt')
    print('[+] wrote', out_dir / 'stage2_decrypted.bin', 'magic=', stage2[:8].hex())
    find_flags('stage2_decrypted.bin', stage2)

    dropped = aes_ecb_dec(stage_key, (d / 'dropped_ct.bin').read_bytes())
    (out_dir / 'dropped_blob_decrypted.bin').write_bytes(dropped)
    dump_strings(dropped, out_dir / 'dropped_blob_strings.txt')
    print('[+] wrote', out_dir / 'dropped_blob_decrypted.bin', 'magic=', dropped[:8].hex())
    find_flags('dropped_blob_decrypted.bin', dropped)

    if args.intercepted:
        inter = Path(args.intercepted).read_bytes()
        print('[+] intercepted size=', len(inter), 'mod16=', len(inter) % 16, 'head=', inter[:16].hex())
        find_flags('intercepted raw', inter)
        # If stage2 strings reveal a key/IV, use this block as the next hook point.
        # The stage2 binary is the code that knows how to decrypt/parse intercepted.bin.

if __name__ == '__main__':
    main()
