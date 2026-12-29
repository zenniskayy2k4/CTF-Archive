#!/usr/bin/env python3
from pathlib import Path

CUSTOM_B64 = b'ghiSTUQRDVWXYZabcdef6789-opqrstuvwxyz0145ABCjklmnJKLMNOPEF23GHI_'

# Recovered decoded plaintext that stage1 checks sparsely and stage2 maps to aescbc.CONSTS^0x36
PLAINTEXT = b'Suuuup3r_pr1v@te_key_gener4t3d_congr4st_de3402b3443d9c492861150444cdf45f4c9e6d071d23074512a75c3478ffdaca'
FLAG = b'CSCV2025{nice_d3crypt_submit_this_flag}'

def custom_b64_encode(data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 3):
        chunk = data[i:i+3]
        n = int.from_bytes(chunk.ljust(3, b'\0'), 'big')
        out.append(CUSTOM_B64[(n >> 18) & 0x3f])
        out.append(CUSTOM_B64[(n >> 12) & 0x3f])
        out.append(CUSTOM_B64[(n >> 6) & 0x3f] if len(chunk) > 1 else ord('='))
        out.append(CUSTOM_B64[n & 0x3f] if len(chunk) > 2 else ord('='))
    return bytes(out)

def rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xff
        s[i], s[j] = s[j], s[i]
    out = bytearray()
    i = j = 0
    for b in data:
        i = (i + 1) & 0xff
        j = (j + s[i]) & 0xff
        s[i], s[j] = s[j], s[i]
        out.append(b ^ s[(s[i] + s[j]) & 0xff])
    return bytes(out)

def main() -> None:
    arg1 = custom_b64_encode(PLAINTEXT)
    print('[+] decoded stage1 plaintext:')
    print(PLAINTEXT.decode())
    print('[+] argv[1] for chall.exe:')
    print(arg1.decode())
    print('[+] argv[2] must be: 10')
    print('[+] flag:')
    print(FLAG.decode())

    blob = Path('encrypted_blob.bin')
    if blob.exists():
        dec = rc4(arg1, blob.read_bytes())
        Path('decrypted_blob.bin').write_bytes(dec)
        if FLAG in dec:
            print('[+] decrypted_blob.bin written; flag found inside decrypted shellcode')

if __name__ == '__main__':
    main()
