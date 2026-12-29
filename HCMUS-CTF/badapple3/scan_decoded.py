#!/usr/bin/env python3
import sys, re, os

FLAG = re.compile(rb"HCMUS-CTF\{[a-z0-9_]{46}\}")

MAGICS = [
    (b"PK\x03\x04", "zip"),
    (b"\x7fELF", "elf"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpg"),
    (b"GIF89a", "gif"),
    (b"GIF87a", "gif"),
    (b"\x1f\x8b\x08", "gzip"),
    (b"7z\xbc\xaf\x27\x1c", "7z"),
    (b"Rar!\x1a\x07", "rar"),
    (b"\xfd7zXZ\x00", "xz"),
    (b"BZh", "bzip2"),
    (b"ustar", "tar-ish"),
    (b"HCMUS-CTF{", "flag-prefix"),
]

BITREV = bytes(int(f"{i:08b}"[::-1], 2) for i in range(256))

def bitshift_stream(data, shift):
    if shift == 0:
        return data
    out = bytearray(max(0, len(data) - 1))
    r = 8 - shift
    for i in range(len(out)):
        out[i] = ((data[i] << shift) & 0xff) | (data[i + 1] >> r)
    return bytes(out)

def scan_blob(name, data):
    m = FLAG.search(data)
    if m:
        print(f"[+] FLAG in {name}: {m.group().decode()}")
        return True

    found = False
    for magic, desc in MAGICS:
        off = data.find(magic)
        if off != -1:
            print(f"[+] magic {desc} in {name} at offset {off}")
            found = True

            # dump từ magic ra file để thử file/7z/binwalk
            out = f"carved_{name.replace('/', '_')}_{desc}_{off}.bin"
            with open(out, "wb") as f:
                f.write(data[off:])
            print(f"    wrote {out}")
    return found

def variants(data):
    yield "raw", data
    yield "xorff", bytes(b ^ 0xff for b in data)
    yield "bitrev", data.translate(BITREV)
    yield "xorff_bitrev", bytes(b ^ 0xff for b in data).translate(BITREV)

def main(paths):
    anyhit = False
    for path in paths:
        if not os.path.exists(path):
            continue
        print(f"\n===== {path} =====")
        data = open(path, "rb").read()

        # ưu tiên block=4 trước; với file quá to vẫn chạy được, nhưng block2 1.2GB có thể hơi lâu
        for vname, vdata in variants(data):
            for shift in range(8):
                sdata = bitshift_stream(vdata, shift)
                name = f"{os.path.basename(path)}:{vname}:shift{shift}"
                if scan_blob(name, sdata):
                    anyhit = True

    if not anyhit:
        print("\n[-] No flag/magic found in decoded files under simple transforms.")

if __name__ == "__main__":
    main(sys.argv[1:])
