#!/usr/bin/env python3
from PIL import Image, ExifTags
import numpy as np
from scipy.fftpack import dct
import re
import sys

def decode_lens_model(s):
    v = 0
    out = ""
    for c in s:
        if c == "+":
            v += 1
        elif c == "-":
            v -= 1
        elif c == ".":
            out += chr(v)
    return out

def dct2(block):
    return dct(dct(block.T, norm="ortho").T, norm="ortho")

def bits_to_bytes(bits, msb=True):
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        chunk = bits[i:i+8]
        val = 0

        if msb:
            for b in chunk:
                val = (val << 1) | b
        else:
            for j, b in enumerate(chunk):
                val |= b << j

        out.append(val)

    return bytes(out)

def xor_with_key(data, key, key_offset=0):
    key = key.encode()
    return bytes(
        b ^ key[(i + key_offset) % len(key)]
        for i, b in enumerate(data)
    )

def extract_bits(channel, cy, cx, mode):
    h, w = channel.shape
    h -= h % 8
    w -= w % 8
    channel = channel[:h, :w]

    bits = []

    for y in range(0, h, 8):
        for x in range(0, w, 8):
            block = channel[y:y+8, x:x+8].astype(np.float32) - 128
            coeff = dct2(block)[cy, cx]
            q = int(round(coeff))

            if mode == "abs_lsb":
                bit = abs(q) & 1
            elif mode == "lsb":
                bit = q & 1
            elif mode == "positive":
                bit = 1 if q > 0 else 0
            elif mode == "negative":
                bit = 1 if q < 0 else 0
            else:
                raise ValueError(mode)

            bits.append(bit)

    return bits

def get_exif(img):
    result = {}
    exif = img.getexif()
    for k, v in exif.items():
        name = ExifTags.TAGS.get(k, str(k))
        result[name] = v
    return result

def printable_score(data):
    if not data:
        return 0
    printable = sum(1 for b in data if b in b"\r\n\t" or 32 <= b <= 126)
    return printable / len(data)

def main():
    if len(sys.argv) != 2:
        print(f"Usage: py -3.12 {sys.argv[0]} frequency_trap.png")
        sys.exit(1)

    path = sys.argv[1]
    img = Image.open(path).convert("RGB")

    exif = get_exif(img)
    print("[+] EXIF fields found:")
    for k, v in exif.items():
        print(f"    {k}: {v}")

    lens = exif.get("LensModel") or exif.get("Lens Model")
    if lens:
        password = decode_lens_model(str(lens))
    else:
        password = "frequencypass"

    print(f"[+] Decoded password: {password}")

    ycbcr = img.convert("YCbCr")
    arr = np.array(ycbcr)

    channels = {
        "Y": arr[:, :, 0],
        "Cb": arr[:, :, 1],
        "Cr": arr[:, :, 2],
    }

    coeffs = [
        (3, 3),   # zero-based coeff3x3
        (2, 2),   # fallback nếu tác giả dùng one-based
    ]

    bit_modes = [
        "abs_lsb",
        "lsb",
        "positive",
        "negative",
    ]

    flag_patterns = [
        rb"TraceBash\{[^}\r\n]{1,200}\}",
        rb"tracebash\{[^}\r\n]{1,200}\}",
        rb"FLAG\{[^}\r\n]{1,200}\}",
        rb"flag\{[^}\r\n]{1,200}\}",
        rb"TBCTF\{[^}\r\n]{1,200}\}",
        rb"ctf\{[^}\r\n]{1,200}\}",
    ]

    best = []

    for ch_name, channel in channels.items():
        for cy, cx in coeffs:
            for bit_mode in bit_modes:
                print(f"[+] Trying channel={ch_name}, coeff=({cy},{cx}), mode={bit_mode}")

                bits = extract_bits(channel, cy, cx, bit_mode)

                for bit_offset in range(8):
                    sliced_bits = bits[bit_offset:]

                    for endian_name, msb in [("MSB", True), ("LSB", False)]:
                        raw = bits_to_bytes(sliced_bits, msb=msb)

                        for key_offset in range(len(password)):
                            data = xor_with_key(raw, password, key_offset)

                            for pat in flag_patterns:
                                m = re.search(pat, data)
                                if m:
                                    print()
                                    print("[+] FOUND FLAG")
                                    print(f"    channel    : {ch_name}")
                                    print(f"    coeff      : ({cy},{cx})")
                                    print(f"    bit_mode   : {bit_mode}")
                                    print(f"    bit_offset : {bit_offset}")
                                    print(f"    endian     : {endian_name}")
                                    print(f"    key_offset : {key_offset}")
                                    print()
                                    print(data[m.start():m.end()].decode(errors="replace"))
                                    return

                            sample = data[:300]
                            score = printable_score(sample)
                            if score > 0.85 and b"{" in sample:
                                best.append((
                                    score,
                                    ch_name,
                                    cy,
                                    cx,
                                    bit_mode,
                                    bit_offset,
                                    endian_name,
                                    key_offset,
                                    sample
                                ))

    print()
    print("[-] Exact flag pattern not found.")
    print("[*] Best suspicious printable candidates:")

    best = sorted(best, reverse=True, key=lambda x: x[0])[:20]

    for item in best:
        score, ch_name, cy, cx, bit_mode, bit_offset, endian_name, key_offset, sample = item
        clean = bytes(b if b in b"\r\n\t" or 32 <= b <= 126 else ord(".") for b in sample)
        print()
        print("=" * 80)
        print(f"score      : {score:.2f}")
        print(f"channel    : {ch_name}")
        print(f"coeff      : ({cy},{cx})")
        print(f"bit_mode   : {bit_mode}")
        print(f"bit_offset : {bit_offset}")
        print(f"endian     : {endian_name}")
        print(f"key_offset : {key_offset}")
        print(clean.decode(errors="replace"))

if __name__ == "__main__":
    main()