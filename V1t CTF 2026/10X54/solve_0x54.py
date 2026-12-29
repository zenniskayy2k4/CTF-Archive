#!/usr/bin/env python3
from pathlib import Path

FW = Path('ducktricks.bin')
if not FW.exists():
    FW = Path('/mnt/data/ducktricks.bin')

blob = FW.read_bytes()

# From esptool image_info:
# segment 0 is DROM: file offset 0x18 -> virtual address 0x3c030020
DROM_FILE_OFF = 0x18
DROM_VADDR = 0x3C030020

def drom_read(vaddr: int, size: int) -> bytes:
    off = DROM_FILE_OFF + (vaddr - DROM_VADDR)
    return blob[off:off + size]

def xor42(bs: bytes) -> bytes:
    return bytes(b ^ 0x42 for b in bs)

# The firmware's DROM pointers are accidentally 8 bytes too early.
PTR_BUG_FIX = 8

print('[*] checking the pointer bug:')
for name, ptr, n in [
    ('bad DENIED ptr', 0x3C030120, 8),
    ('fixed DENIED ptr', 0x3C030120 + PTR_BUG_FIX, 8),
    ('bad GRANTED ptr', 0x3C030128, 9),
    ('fixed GRANTED ptr', 0x3C030128 + PTR_BUG_FIX, 9),
    ('bad prompt ptr', 0x3C030131, 5),
    ('fixed prompt ptr', 0x3C030131 + PTR_BUG_FIX, 5),
]:
    print(f'    {name:17s}: {xor42(drom_read(ptr, n))!r}')

# Reversed from the key generation block:
#   state = 0xfdd09456 after the LFSR/CRC check
#   for 16 bytes:
#       state = state * 0x6c62272e + 0x07354a6b  (mod 2^32)
#       key[i] = state >> 24
seed = 0xFDD09456
mul = 0x6C62272E
add = 0x07354A6B
key = []
state = seed
for _ in range(16):
    state = (state * mul + add) & 0xFFFFFFFF
    key.append((state >> 24) & 0xFF)
key = bytes(key)
print(f'[*] xor key = {key.hex()}')

# Reversed from the three memcpy calls before printing the flag.
# The same 8-byte pointer bug applies here too.
flag_chunks = [
    (0x3C030160 + PTR_BUG_FIX, 0x0C),
    (0x3C030153 + PTR_BUG_FIX, 0x0D),
    (0x3C030146 + PTR_BUG_FIX, 0x0D),
]
ct = b''.join(drom_read(ptr, n) for ptr, n in flag_chunks)
flag = bytes(c ^ i ^ key[i & 0xF] for i, c in enumerate(ct))

print(f'[*] ciphertext = {ct.hex()}')
print(f'[+] flag = {flag.decode()}')
