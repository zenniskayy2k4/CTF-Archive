#!/usr/bin/env python3
import struct
import sys


NEEDLES = [
    b"SkillBit{",
    b"SKILCFG1",
    b"Chrome Updater",
    b"RsaAes",
    b"xorData",
    b"encryptedData",
    b"keyData",
    b"TcpClient",
    b"GetDocuments",
]


def u16(b, o):
    if o + 2 > len(b):
        raise ValueError
    return struct.unpack_from("<H", b, o)[0]


def u32(b, o):
    if o + 4 > len(b):
        raise ValueError
    return struct.unpack_from("<I", b, o)[0]


def pe_span(data, off):
    if data[off:off + 2] != b"MZ":
        return None
    try:
        pe = off + u32(data, off + 0x3C)
        if data[pe:pe + 4] != b"PE\0\0":
            return None
        nsect = u16(data, pe + 6)
        opt_size = u16(data, pe + 20)
        sect = pe + 24 + opt_size
        end = sect
        for i in range(nsect):
            s = sect + 40 * i
            raw_size = u32(data, s + 16)
            raw_ptr = u32(data, s + 20)
            end = max(end, off + raw_ptr + raw_size)
        return max(end, off + 0x400)
    except Exception:
        return None


def main(path):
    data = open(path, "rb").read()
    pos = 0
    while True:
        off = data.find(b"MZ", pos)
        if off < 0:
            break
        pos = off + 2
        end = pe_span(data, off)
        if not end:
            continue
        blob = data[off:min(end, len(data))]
        hits = [n.decode(errors="replace") for n in NEEDLES if n in blob]
        if hits:
            print(f"0x{off:x} size~0x{len(blob):x} hits={hits}")


if __name__ == "__main__":
    main(sys.argv[1])
