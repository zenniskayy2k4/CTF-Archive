#!/usr/bin/env python3
import re
import sys
from hashlib import md5, sha1, sha256
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


PAYLOAD = bytes.fromhex("76272d094c3d5e23d8a43ad094d6b9d38a80eca10884a7659b1718c11ae6b9e17f2d6644a149bd77ea5ddc774449f386")


def aes_dec(key, iv, ct):
    d = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return d.update(ct) + d.finalize()


def printable_score(b):
    return sum(c in b"\r\n\t" or 32 <= c < 127 for c in b) / max(1, len(b))


def check(desc, key, seen):
    if len(key) not in (16, 24, 32) or key in seen:
        return
    seen.add(key)
    modes_to_try = [
        ("ivprefix", PAYLOAD[:16], PAYLOAD[16:]),
        ("zero-skip16", b"\0" * 16, PAYLOAD[16:]),
        ("zero-all", b"\0" * 16, PAYLOAD),
    ]
    for mode, iv, ct in modes_to_try:
        if len(ct) % 16:
            continue
        try:
            pt = aes_dec(key, iv, ct)
        except Exception:
            continue
        pad = pt[-1]
        ok = 1 <= pad <= 16 and pt.endswith(bytes([pad]) * pad)
        raw = pt[:-pad] if ok else pt
        if ok or printable_score(raw) > 0.85 or b"SkillBit{" in raw or b"{" in raw:
            print(mode, desc, key.hex(), repr(key), ok, printable_score(raw), raw)


def main(path):
    data = open(path, "rb").read()
    seen = set()
    # ASCII strings and all 16-byte windows within them.
    for m in re.finditer(rb"[\x20-\x7e]{6,}", data):
        s = m.group(0)
        for base in {s, s.lower(), s.upper(), s.strip()}:
            for i in range(0, max(1, len(base) - 15)):
                check(f"ascii@0x{m.start()+i:x}", base[i:i + 16], seen)
            for h in (md5(base).digest(), sha1(base).digest()[:16], sha256(base).digest()[:16], sha256(base).digest()):
                check(f"hash-ascii@0x{m.start():x}", h, seen)
    # UTF-16LE printable strings.
    for m in re.finditer((rb"(?:[\x20-\x7e]\x00){6,}"), data):
        try:
            s = m.group(0).decode("utf-16le").encode()
        except Exception:
            continue
        for i in range(0, max(1, len(s) - 15)):
            check(f"utf16@0x{m.start()+2*i:x}", s[i:i + 16], seen)
        for h in (md5(s).digest(), sha1(s).digest()[:16], sha256(s).digest()[:16], sha256(s).digest()):
            check(f"hash-utf16@0x{m.start():x}", h, seen)
    print("tested", len(seen), "keys")


if __name__ == "__main__":
    main(sys.argv[1])
