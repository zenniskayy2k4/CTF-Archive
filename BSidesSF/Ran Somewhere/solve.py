#!/usr/bin/env python3
"""
Ran Somewhere — CTF Reverse Engineering Solver
===============================================
Challenge: Binary encrypts flag using AES-256-CBC.
Key is static (derived from hostname via ECDH with embedded EC private key).
Captured key via GDB breakpoint at BIO_set_cipher() in libcrypto.so.3.

Usage:
    pip install pycryptodome
    python3 solve.py flag.enc
"""

import sys
import base64
from Crypto.Cipher import AES


def pkcs7_unpad(data: bytes) -> bytes:
    pad_len = data[-1]
    if 1 <= pad_len <= 16 and data[-pad_len:] == bytes([pad_len] * pad_len):
        return data[:-pad_len]
    return data


def parse_flag_enc(path: str):
    """Parse the 3-line base64 flag.enc file."""
    with open(path) as f:
        lines = f.read().strip().split('\n')

    if len(lines) != 3:
        raise ValueError(f"Expected 3 lines, got {len(lines)}")

    ec_pubkey  = base64.b64decode(lines[0])   # 256 bytes: EC ephemeral public key
    iv         = base64.b64decode(lines[1])   #  16 bytes: AES-256-CBC IV (random)
    ciphertext = base64.b64decode(lines[2])   #  32 bytes: AES-256-CBC ciphertext

    assert len(ec_pubkey)  == 256, f"EC pubkey size mismatch: {len(ec_pubkey)}"
    assert len(iv)         ==  16, f"IV size mismatch: {len(iv)}"
    assert len(ciphertext) ==  32, f"Ciphertext size mismatch: {len(ciphertext)}"

    return ec_pubkey, iv, ciphertext


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "flag.enc"

    print(f"[*] Parsing {path}...")
    ec_pubkey, iv, ciphertext = parse_flag_enc(path)

    print(f"    EC pubkey  : {ec_pubkey.hex()[:48]}... ({len(ec_pubkey)} bytes)")
    print(f"    IV         : {iv.hex()} ({len(iv)} bytes)")
    print(f"    Ciphertext : {ciphertext.hex()} ({len(ciphertext)} bytes)")

    # -----------------------------------------------------------------------
    # AES-256-CBC key — captured via GDB at BIO_set_cipher()
    #
    # How it's derived (from reverse engineering):
    #   1. hostname → wyhash → 8-byte RC4 key
    #   2. RC4-decrypt embedded EC private key (stored encrypted in binary)
    #   3. ECDH_compute_key(ec_priv, embedded_static_pubkey) → 64-byte secret
    #   4. secret XOR embedded_mask → AES key (first 32 bytes used)
    #
    # Key is CONSTANT on same machine (hostname doesn't change between runs).
    # IV is random per run (getrandom syscall), stored in flag.enc line 2.
    # -----------------------------------------------------------------------
    KEY = bytes.fromhex(
        "bfa5a5d5c020cb4b0338ad0cee6900ac"
        "2fc10e4c154922952c341085ee1687ca"
    )

    print(f"\n[*] AES-256 Key (static): {KEY.hex()}")
    print(f"[*] Decrypting with AES-256-CBC...")

    cipher    = AES.new(KEY, AES.MODE_CBC, iv)
    plaintext = cipher.decrypt(ciphertext)
    plaintext = pkcs7_unpad(plaintext)

    print(f"\n{'=' * 50}")
    print(f"  FLAG: {plaintext.decode('utf-8', errors='replace')}")
    print(f"{'=' * 50}")


if __name__ == "__main__":
    main()
