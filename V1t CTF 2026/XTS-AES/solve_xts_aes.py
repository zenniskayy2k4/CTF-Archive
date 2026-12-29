#!/usr/bin/env python3
import json
import re
import hmac
import hashlib
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

EFUSE_PATH = Path('efuse_sum.json')
FLASH_PATH = Path('flash_dump.bin')

# Recovered from leaked_debug_firmware.bin:
# derive_key(user_data, 24, mac, 6, out_key, 32):
#   digest = HMAC-SHA256(STATIC_HMAC_KEY, user_data)
#   out_key = PBKDF2-HMAC-SHA256(digest, mac, 0x1000, 32)
STATIC_HMAC_KEY = bytes.fromhex('855780fc45bce8878d68f0040630cdbb')
PBKDF2_ROUNDS = 0x1000
FLAGDATA_OFF = 0x113000
FLAGDATA_SIZE = 0x1000


def parse_efuse_summary(path: Path):
    text = path.read_text(errors='replace')
    data = json.loads(text[text.index('{'):])

    # BLOCK_USR_DATA is 32 bytes in eFuse, but firmware only reads first 24 bytes.
    user_data = bytes.fromhex(data['BLOCK_USR_DATA']['value'].replace(' ', ''))[:24]

    # MAC value is printed as d0:cf:13:2f:36:c8 (OK). Strip the status text.
    mac_str = data['MAC']['value'].split()[0]
    mac = bytes.fromhex(mac_str.replace(':', ''))
    return user_data, mac


def esp32s3_xts_decrypt(ciphertext: bytes, key: bytes, flash_addr: int) -> bytes:
    """AES-XTS flash decryption with Espressif's 0x80-byte block/reverse-byte scheme."""
    if len(key) not in (32, 64):
        raise ValueError('AES-XTS key must be 32 or 64 bytes')
    if flash_addr % 16 != 0:
        raise ValueError('flash address must be 16-byte aligned')

    pad_left = flash_addr % 0x80
    data = b'\x00' * pad_left + ciphertext
    pad_right = (-len(data)) % 0x80
    data += b'\x00' * pad_right

    out = []
    addr = flash_addr
    for i in range(0, len(data), 0x80):
        block = data[i:i + 0x80]
        tweak = (addr & ~0x7f).to_bytes(4, 'little') + b'\x00' * 12
        cipher = Cipher(algorithms.AES(key), modes.XTS(tweak), backend=default_backend())
        dec = cipher.decryptor()
        # ESP hardware reverses each 1024-bit block before/after normal XTS.
        out.append(dec.update(block[::-1])[::-1])
        addr += 0x80

    plaintext = b''.join(out)
    if pad_right:
        plaintext = plaintext[:-pad_right]
    if pad_left:
        plaintext = plaintext[pad_left:]
    return plaintext


def main():
    user_data, mac = parse_efuse_summary(EFUSE_PATH)
    digest = hmac.new(STATIC_HMAC_KEY, user_data, hashlib.sha256).digest()
    xts_key = hashlib.pbkdf2_hmac('sha256', digest, mac, PBKDF2_ROUNDS, 32)

    flash = FLASH_PATH.read_bytes()
    enc_flagdata = flash[FLAGDATA_OFF:FLAGDATA_OFF + FLAGDATA_SIZE]
    flagdata = esp32s3_xts_decrypt(enc_flagdata, xts_key, FLAGDATA_OFF)

    m = re.search(rb'[A-Za-z0-9_]+\{[^}\x00]+\}', flagdata)
    print(f'user_data = {user_data.hex()}')
    print(f'mac       = {mac.hex()}')
    print(f'xts_key   = {xts_key.hex()}')
    if m:
        print('flag      = ' + m.group(0).decode())
    else:
        print('flag not found; first 128 decrypted bytes:')
        print(flagdata[:128].hex())


if __name__ == '__main__':
    main()
