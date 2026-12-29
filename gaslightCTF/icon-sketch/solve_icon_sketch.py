#!/usr/bin/env python3
import base64
import re
import struct
import sys
from pathlib import Path

LOW = "abcdefghijklmnopqrstuvwxyz"
ATBASH = str.maketrans(LOW, LOW[::-1])

def png_chunks(data):
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        raise SystemExit("not a PNG")
    pos = 8
    while pos + 12 <= len(data):
        n = struct.unpack(">I", data[pos:pos+4])[0]
        typ = data[pos+4:pos+8]
        payload = data[pos+8:pos+8+n]
        yield typ, payload
        pos += 12 + n

def extract_xmp_and_text(data):
    out = []
    for typ, payload in png_chunks(data):
        if typ == b"iTXt":
            # keyword\0 compression_flag compression_method language\0 translated_keyword\0 text
            parts = payload.split(b"\0", 5)
            if len(parts) == 6:
                out.append(parts[5].decode("utf-8", "ignore"))
        elif typ == b"tEXt":
            out.append(payload.decode("latin1", "ignore"))
        elif typ == b"eXIf":
            out.append(payload.decode("latin1", "ignore"))
    return "\n".join(out)

def b64decode_ascii(s):
    return base64.b64decode(s).decode("ascii")

def main(path):
    data = Path(path).read_bytes()
    meta = extract_xmp_and_text(data)

    # The two useful Base64 titles are in dc:title and Iptc4xmpExt:AOTitle.
    b64s = re.findall(r">([A-Za-z0-9+/=]{20,})<|\x00([A-Za-z0-9+/=]{20,})", meta)
    vals = []
    for a, b in b64s:
        s = a or b
        try:
            dec = b64decode_ascii(s)
        except Exception:
            continue
        if dec not in vals:
            vals.append(dec)

    title = next(v for v in vals if "{" in v or "?" in v)
    artwork_hex = next(v for v in vals if re.fullmatch(r"[0-9a-fA-F ]+", v))
    artwork = bytes.fromhex(artwork_hex).decode("ascii")

    # The normal Title is Atbash'd. The Artwork title supplies the missing chars.
    title = title.translate(ATBASH)
    flag = "".join(x if x != "." else y for x, y in zip(title, artwork))
    print(flag)

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "icon.png")
