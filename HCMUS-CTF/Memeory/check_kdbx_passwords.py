import hashlib
import itertools
import string
import struct
import sys
from pathlib import Path

from Cryptodome.Cipher import AES


TAIL = "_geez_i_sure_hope_nobody_find_this_super_secret_password"
SECOND_CHARS = "&JXw"
OFFSETS = [0x30981B98, 0x3ABBFD30, 0xA095E000, 0xAA186BB0]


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


def transformed_key(seed, rounds, composite):
    cipher = AES.new(seed, AES.MODE_ECB)
    out = composite
    for _ in range(rounds):
        out = cipher.encrypt(out)
    return hashlib.sha256(out).digest()


def stream_start_matches(blob, password):
    fields, header_end = parse_header(blob)
    composite = hashlib.sha256(hashlib.sha256(password.encode()).digest()).digest()
    tkey = transformed_key(fields[5], struct.unpack("<Q", fields[6])[0], composite)
    master = hashlib.sha256(fields[4] + tkey).digest()
    encrypted = blob[header_end : header_end + 64]
    plain = AES.new(master, AES.MODE_CBC, fields[7]).decrypt(encrypted)
    return plain[:32] == fields[9]


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"Usage: {sys.argv[0]} <raw-image>")

    raw_path = Path(sys.argv[1])
    candidates = (
        first + second + TAIL
        for first, second in itertools.product(string.printable.strip(), SECOND_CHARS)
    )
    blobs = {}
    with raw_path.open("rb") as f:
        for offset in OFFSETS:
            f.seek(offset)
            blobs[offset] = f.read(4096)

    hits = []
    for password in candidates:
        for offset, blob in blobs.items():
            try:
                if stream_start_matches(blob, password):
                    hits.append((offset, password))
                    print(f"HIT offset=0x{offset:x} password={password}")
            except Exception:
                pass
    print(f"hits={len(hits)}")


if __name__ == "__main__":
    main()
