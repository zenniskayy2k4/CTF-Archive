import gzip
import hashlib
import struct
import sys
from pathlib import Path

from Cryptodome.Cipher import AES
from Cryptodome.Util.Padding import unpad


PASSWORD = b"Aww_geez_i_sure_hope_nobody_find_this_super_secret_password"


def transform_key(seed, rounds, key):
    cipher = AES.new(seed, AES.MODE_ECB)
    out = key
    for _ in range(rounds):
        out = cipher.encrypt(out)
    return hashlib.sha256(out).digest()


def parse_header(data):
    pos = 12
    fields = {}
    while pos < len(data):
        field_id = data[pos]
        size = struct.unpack_from("<H", data, pos + 1)[0]
        pos += 3
        fields[field_id] = data[pos : pos + size]
        pos += size
        if field_id == 0:
            break
    return fields, pos


def main():
    path = Path(sys.argv[1])
    data = path.read_bytes()
    fields, header_end = parse_header(data)

    composite = hashlib.sha256(hashlib.sha256(PASSWORD).digest()).digest()
    transformed = transform_key(fields[5], struct.unpack("<Q", fields[6])[0], composite)
    master_key = hashlib.sha256(fields[4] + transformed).digest()

    encrypted = data[header_end:]
    encrypted = encrypted[: len(encrypted) - (len(encrypted) % 16)]
    plain = AES.new(master_key, AES.MODE_CBC, fields[7]).decrypt(encrypted)

    print("header_end", header_end, "encrypted", len(data) - header_end, "decrypted", len(plain))
    print("stream_start_match", plain[:32] == fields[9])

    pos = 32
    out = b""
    while pos + 40 <= len(plain):
        block_id, = struct.unpack_from("<I", plain, pos)
        digest = plain[pos + 4 : pos + 36]
        size, = struct.unpack_from("<I", plain, pos + 36)
        pos += 40
        block = plain[pos : pos + size]
        pos += size
        print("block", block_id, "size", size, "avail", len(block), "hash_ok", hashlib.sha256(block).digest() == digest)
        if not size:
            break
        out += block

    for source in [out, plain[32:]]:
        for trim in [0, 1, 2, 4, 8, 16, 32, 64]:
            try:
                blob = gzip.decompress(source[:-trim] if trim else source)
            except Exception:
                continue
            print(blob.decode("utf-8", errors="replace"))
            return


if __name__ == "__main__":
    main()
