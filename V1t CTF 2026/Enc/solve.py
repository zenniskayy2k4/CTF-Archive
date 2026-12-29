#!/usr/bin/env python3
from pathlib import Path
import struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

# Extracted from enc.exe NativeAOT string blobs.
HEX_A = "926c3b1ec823f9414596ac39cbedb742f6b3e9a9411517da358c4f93ff630841bd3aea9a1010941ab48117ca1faa7c85"
HEX_B = "ba6168403341c29303bbe73e9b9c5ee1636ccc4e63d7e3fcbcc24a96de1569a8d588ffe4caf4541165281f7aada9eaf66ff2b3c527232a1fce8a56fa3ece728a769b3e816ec195fee556dc18"


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    n = block_size - len(data) % block_size
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    n = data[-1]
    if n < 1 or n > block_size or data[-n:] != bytes([n]) * n:
        raise ValueError("bad PKCS#7 padding")
    return data[:-n]


def aes_cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(pkcs7_pad(data)) + encryptor.finalize()


def aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
    return decryptor.update(data) + decryptor.finalize()


def rotl32(x: int, n: int) -> int:
    return ((x << n) & 0xFFFFFFFF) | (x >> (32 - n))


def qr(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = rotl32(x[b] ^ x[c], 7)


def chacha7539_xor(key: bytes, nonce: bytes, data: bytes, counter: int = 0) -> bytes:
    # BouncyCastle ChaCha7539Engine = IETF ChaCha20: 32-byte key, 12-byte nonce, 32-bit counter.
    const = b"expand 32-byte k"
    out = bytearray()
    for off in range(0, len(data), 64):
        state = list(struct.unpack("<4I", const) + struct.unpack("<8I", key) + (counter & 0xFFFFFFFF,) + struct.unpack("<3I", nonce))
        work = state[:]
        for _ in range(10):
            qr(work, 0, 4, 8, 12); qr(work, 1, 5, 9, 13); qr(work, 2, 6, 10, 14); qr(work, 3, 7, 11, 15)
            qr(work, 0, 5, 10, 15); qr(work, 1, 6, 11, 12); qr(work, 2, 7, 8, 13); qr(work, 3, 4, 9, 14)
        keystream = struct.pack("<16I", *[((work[i] + state[i]) & 0xFFFFFFFF) for i in range(16)])
        chunk = data[off:off + 64]
        out.extend(a ^ b for a, b in zip(chunk, keystream))
        counter = (counter + 1) & 0xFFFFFFFF
    return bytes(out)


def main():
    enc_path = Path("flag.enc")
    if not enc_path.exists():
        enc_path = Path("/mnt/data/flag.enc")
    ct = enc_path.read_bytes()

    seed = bytes.fromhex(HEX_A)
    iv = seed[:16]
    aes_cbc_key = seed[16:]             # 32-byte AES-256 key

    material = aes_cbc_encrypt(aes_cbc_key, iv, bytes.fromhex(HEX_B))
    aes_ecb_key = material[:32]
    chacha_key = material[32:64]
    chacha_nonce = material[64:76]

    after_chacha = chacha7539_xor(chacha_key, chacha_nonce, ct)
    padded_png = aes_ecb_decrypt(aes_ecb_key, after_chacha)
    png = pkcs7_unpad(padded_png)

    Path("flag.png").write_bytes(png)
    print("wrote flag.png")


if __name__ == "__main__":
    main()
