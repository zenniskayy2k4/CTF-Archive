#!/usr/bin/env python3
import argparse
import hashlib
import re
import struct
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def derive_broken_key(a=1, b=1, c=3):
    # np.abs(np.nan).astype("<f8") canonical positive quiet NaN:
    # little-endian double 0x7ff8000000000000
    nan64 = struct.pack("<Q", 0x7ff8000000000000)

    return hashlib.sha256(
        b"TriKDF-v1 AES-256\x00"
        + struct.pack(">III", a, b, c)
        + nan64 * 8
    ).digest()


def decrypt_flag(nonce_hex, ciphertext_hex):
    key = derive_broken_key()
    nonce = bytes.fromhex(nonce_hex)
    ciphertext = bytes.fromhex(ciphertext_hex)
    return AESGCM(key).decrypt(nonce, ciphertext, None)


def solve_remote(host, port, use_ssl=False):
    from pwn import remote

    io = remote(host, port, ssl=use_ssl)

    io.sendlineafter(b"> ", b"2")
    io.sendlineafter(b"Side A:", b"1")
    io.sendlineafter(b"Side B:", b"1")
    io.sendlineafter(b"Side C:", b"3")

    io.recvuntil(b"nonce=")
    nonce = io.recvline().strip().decode()

    io.recvuntil(b"ciphertext=")
    ciphertext = io.recvline().strip().decode()

    flag = decrypt_flag(nonce, ciphertext)
    print(flag.decode())


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("host", nargs="?")
    parser.add_argument("port", nargs="?", type=int)
    parser.add_argument("--ssl", action="store_true")
    parser.add_argument("--nonce")
    parser.add_argument("--ciphertext")
    args = parser.parse_args()

    if args.nonce and args.ciphertext:
        print(decrypt_flag(args.nonce, args.ciphertext).decode())
    else:
        solve_remote(args.host, args.port, args.ssl)