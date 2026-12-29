#!/usr/bin/env python3
"""
CTF Write-up: lfstream
Giải mã file PNG bị mã hóa bằng 32-bit Galois LFSR.
Attack: Known Plaintext Attack trên PNG header.
"""

import struct


def next_state(state: int, mask: int) -> int:
    """Galois LFSR: dịch phải 1 bit, XOR mask nếu LSB = 1."""
    return (state >> 1) ^ (mask if state & 1 else 0)


def recover_lfsr_params(ciphertext: bytes) -> tuple:
    """
    Khôi phục (initial_state, mask) từ known plaintext PNG header.

    PNG header cố định (16 bytes đầu):
      89 50 4E 47 0D 0A 1A 0A  <- magic
      00 00 00 0D 49 48 44 52  <- IHDR chunk header
    """
    known_plain = bytes([
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A,
        0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    ])

    # Tính keystream 4 words đầu
    ks_bytes = bytes([ciphertext[i] ^ known_plain[i] for i in range(16)])
    words = struct.unpack('>4I', ks_bytes)
    print(f"[*] Keystream words: {[hex(w) for w in words]}")

    # word0 là initial state
    initial_state = words[0]

    # Derive mask: word1 = (word0 >> 1) XOR mask  (vì word0 & 1 == 1)
    assert words[0] & 1 == 1, "LSB of word0 must be 1 to derive mask"
    mask = (words[0] >> 1) ^ words[1]

    # Xác minh với word2, word3
    assert next_state(words[1], mask) == words[2], "Verification failed (word2)"
    assert next_state(words[2], mask) == words[3], "Verification failed (word3)"
    print(f"[*] initial_state = {hex(initial_state)}")
    print(f"[*] mask          = {hex(mask)}")
    print(f"[+] LFSR parameters verified against 4 words ✓")

    return initial_state, mask


def decrypt(ciphertext: bytes, initial_state: int, mask: int) -> bytes:
    """Sinh lại keystream và XOR để giải mã."""
    n = len(ciphertext)
    result = bytearray(n)
    state = initial_state
    i = 0
    while i < n:
        ks = struct.pack('>I', state)
        chunk = min(4, n - i)
        for j in range(chunk):
            result[i + j] = ciphertext[i + j] ^ ks[j]
        state = next_state(state, mask)
        i += 4
    return bytes(result)


def main():
    import sys
    input_file  = sys.argv[1] if len(sys.argv) > 1 else 'flag.png.enc_lfsr'
    output_file = sys.argv[2] if len(sys.argv) > 2 else 'flag.png'

    print(f"[*] Reading {input_file}...")
    ciphertext = open(input_file, 'rb').read()
    print(f"[*] File size: {len(ciphertext):,} bytes")

    # Bước 1 & 2: KPA + recover LFSR params
    initial_state, mask = recover_lfsr_params(ciphertext)

    # Bước 3: Giải mã
    print(f"[*] Decrypting...")
    plaintext = decrypt(ciphertext, initial_state, mask)

    # Kiểm tra PNG magic
    PNG_MAGIC = bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])
    assert plaintext[:8] == PNG_MAGIC, "Output is not a valid PNG!"
    w, h = struct.unpack('>II', plaintext[16:24])
    print(f"[+] Valid PNG: {w}x{h} px, bit_depth={plaintext[24]}, color_type={plaintext[25]}")

    open(output_file, 'wb').write(plaintext)
    print(f"[+] Saved to {output_file}")


if __name__ == '__main__':
    main()
