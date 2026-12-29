#!/usr/bin/env python3
import struct
import sys


def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]


def cstr(b, o):
    e = b.find(b"\0", o)
    return b[o:e].decode(errors="replace") if e >= 0 else ""


def comp_uint(b, o):
    x = b[o]
    if x & 0x80 == 0:
        return x, 1
    if x & 0xC0 == 0x80:
        return ((x & 0x3F) << 8) | b[o + 1], 2
    return ((x & 0x1F) << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3], 4


def us_strings(us, limit=20000):
    out = []
    i = 1
    while i < len(us) and len(out) < limit:
        try:
            ln, n = comp_uint(us, i)
        except Exception:
            break
        raw = us[i + n:i + n + ln]
        if raw and raw[-1] in (0, 1):
            raw = raw[:-1]
        if raw:
            try:
                s = raw.decode("utf-16le")
            except UnicodeDecodeError:
                s = ""
            if s:
                out.append((i, s))
        i += n + ln
    return out


def parse(data, meta):
    if data[meta:meta + 4] != b"BSJB":
        return None
    version_len = u32(data, meta + 12)
    sp = meta + 16 + ((version_len + 3) & ~3)
    count = u16(data, sp + 2)
    o = sp + 4
    streams = {}
    for _ in range(count):
        off = u32(data, o)
        size = u32(data, o + 4)
        no = o + 8
        name = cstr(data, no)
        o = (no + len(name) + 1 + 3) & ~3
        streams[name] = data[meta + off:meta + off + size]
    return streams


def main(path):
    data = open(path, "rb").read()
    offsets = []
    start = 0
    while True:
        p = data.find(b"BSJB", start)
        if p < 0:
            break
        offsets.append(p)
        start = p + 4
    needles = ["SkillBit", "config.bin", "Chrome Updater", "Google Chrome Update", "SKILCFG1", "TcpClient", "172.", "8443", "GetDocuments", "RsaAes"]
    for off in offsets:
        try:
            streams = parse(data, off)
        except Exception as e:
            print(f"0x{off:x}: parse error {e}")
            continue
        if not streams:
            continue
        strings = streams.get("#Strings", b"")
        us = streams.get("#US", b"")
        hits = []
        blob = strings + b"\0" + us
        for n in needles:
            if n.encode() in blob or n.encode("utf-16le") in blob:
                hits.append(n)
        print(f"0x{off:x}: streams={list(streams)} sizes={{k:len(v) for k,v in streams.items()}} hits={hits}")
        if hits:
            for n in needles:
                nb = n.encode()
                p = strings.find(nb)
                if p >= 0:
                    print(f"  #Strings +0x{p:x}: {n}")
            for idx, s in us_strings(us):
                if any(n.lower() in s.lower() for n in needles):
                    print(f"  #US +0x{idx:x}: {s!r}")


if __name__ == "__main__":
    main(sys.argv[1])
