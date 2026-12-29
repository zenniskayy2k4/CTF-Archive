#!/usr/bin/env python3
import struct
import sys


def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def u64(b, o): return struct.unpack_from("<Q", b, o)[0]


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


def us_str(us, idx):
    if idx <= 0 or idx >= len(us):
        return ""
    ln, n = comp_uint(us, idx)
    raw = us[idx + n:idx + n + ln]
    if raw and raw[-1] in (0, 1):
        raw = raw[:-1]
    try:
        return raw.decode("utf-16le")
    except UnicodeDecodeError:
        return raw.hex()


def idx_size(rows, tid):
    return 2 if rows.get(tid, 0) < 0x10000 else 4


def coded_size(rows, bits, tids):
    return 2 if max(rows.get(t, 0) for t in tids) < (1 << (16 - bits)) else 4


def read_idx(b, o, size):
    return (u16(b, o), o + 2) if size == 2 else (u32(b, o), o + 4)


def skip_table(tid, row, rows, sizes, heap, table, p, strings, method_rows, memberrefs):
    str_sz, guid_sz, blob_sz = heap
    MODULE, TYPEREF, TYPEDEF, FIELD, METHODDEF, PARAM, INTERFACEIMPL, MEMBERREF = 0, 1, 2, 4, 6, 8, 9, 10
    CONSTANT, CUSTOMATTR, FIELDMARSHAL, DECLSEC, CLASSLAYOUT, FIELDLAYOUT = 11, 12, 13, 14, 15, 16
    STANDALONESIG, EVENTMAP, EVENT, PROPERTYMAP, PROPERTY, METHODSEM = 17, 18, 20, 21, 23, 24
    METHODIMPL, MODULEREF, TYPESPEC, IMPLMAP, FIELDRVA, ASSEMBLY = 25, 26, 27, 28, 29, 32
    ASSEMBLYREF, FILE, EXPORTEDTYPE, MANIFESTRESOURCE, NESTEDCLASS, GENERICPARAM = 35, 38, 39, 40, 41, 42
    METHODSPEC, GENERICPARAMCONSTRAINT = 43, 44

    if tid == MODULE:
        return p + 2 + str_sz + guid_sz * 3
    if tid == TYPEREF:
        return p + sizes["ResolutionScope"] + str_sz + str_sz
    if tid == TYPEDEF:
        return p + 4 + str_sz + str_sz + sizes["TypeDefOrRef"] + idx_size(rows, FIELD) + idx_size(rows, METHODDEF)
    if tid == FIELD:
        return p + 2 + str_sz + blob_sz
    if tid == METHODDEF:
        rva = u32(table, p)
        name_i = u16(table, p + 8) if str_sz == 2 else u32(table, p + 8)
        name = cstr(strings, name_i)
        method_rows.append((row, rva, name))
        return p + 8 + str_sz + blob_sz + idx_size(rows, PARAM)
    if tid == PARAM:
        return p + 4 + str_sz
    if tid == INTERFACEIMPL:
        return p + idx_size(rows, TYPEDEF) + sizes["TypeDefOrRef"]
    if tid == MEMBERREF:
        q = p + sizes["MemberRefParent"]
        name_i = u16(table, q) if str_sz == 2 else u32(table, q)
        memberrefs[row] = cstr(strings, name_i)
        return q + str_sz + blob_sz
    if tid == CONSTANT:
        return p + 2 + sizes["HasConstant"] + blob_sz
    if tid == CUSTOMATTR:
        return p + sizes["HasCustomAttribute"] + sizes["CustomAttributeType"] + blob_sz
    if tid == FIELDMARSHAL:
        return p + sizes["HasFieldMarshal"] + blob_sz
    if tid == DECLSEC:
        return p + 2 + sizes["HasDeclSecurity"] + blob_sz
    if tid == CLASSLAYOUT:
        return p + 6 + idx_size(rows, TYPEDEF)
    if tid == FIELDLAYOUT:
        return p + 4 + idx_size(rows, FIELD)
    if tid == STANDALONESIG:
        return p + blob_sz
    if tid == EVENTMAP:
        return p + idx_size(rows, TYPEDEF) + idx_size(rows, EVENT)
    if tid == EVENT:
        return p + 2 + str_sz + sizes["TypeDefOrRef"]
    if tid == PROPERTYMAP:
        return p + idx_size(rows, TYPEDEF) + idx_size(rows, PROPERTY)
    if tid == PROPERTY:
        return p + 2 + str_sz + blob_sz
    if tid == METHODSEM:
        return p + 2 + idx_size(rows, METHODDEF) + sizes["HasSemantics"]
    if tid == METHODIMPL:
        return p + idx_size(rows, TYPEDEF) + sizes["MethodDefOrRef"] * 2
    if tid == MODULEREF:
        return p + str_sz
    if tid == TYPESPEC:
        return p + blob_sz
    if tid == IMPLMAP:
        return p + 2 + sizes["MemberForwarded"] + str_sz + idx_size(rows, MODULEREF)
    if tid == FIELDRVA:
        return p + 4 + idx_size(rows, FIELD)
    if tid == ASSEMBLY:
        return p + 16 + blob_sz + str_sz + str_sz
    if tid == ASSEMBLYREF:
        return p + 12 + blob_sz + str_sz + str_sz + blob_sz
    if tid == FILE:
        return p + 4 + str_sz + blob_sz
    if tid == EXPORTEDTYPE:
        return p + 8 + str_sz + str_sz + sizes["Implementation"]
    if tid == MANIFESTRESOURCE:
        return p + 8 + str_sz + sizes["Implementation"]
    if tid == NESTEDCLASS:
        return p + idx_size(rows, TYPEDEF) * 2
    if tid == GENERICPARAM:
        return p + 4 + sizes["TypeOrMethodDef"] + str_sz
    if tid == METHODSPEC:
        return p + sizes["MethodDefOrRef"] + blob_sz
    if tid == GENERICPARAMCONSTRAINT:
        return p + idx_size(rows, GENERICPARAM) + sizes["TypeDefOrRef"]
    raise RuntimeError(f"unhandled table {tid}")


def parse(path, meta_off):
    data = open(path, "rb").read()
    meta = meta_off
    assert data[meta:meta + 4] == b"BSJB"
    version_len = u32(data, meta + 12)
    sp = meta + 16 + ((version_len + 3) & ~3)
    count = u16(data, sp + 2)
    o = sp + 4
    streams = {}
    for _ in range(count):
        off = u32(data, o)
        size = u32(data, o + 4)
        name_o = o + 8
        name = cstr(data, name_o)
        o = (name_o + len(name) + 1 + 3) & ~3
        streams[name] = data[meta + off: meta + off + size]
        print(f"stream {name:8s} off=0x{off:x} size=0x{size:x}")

    table = streams.get("#~") or streams.get("#-")
    strings = streams["#Strings"]
    us = streams.get("#US", b"")
    heap_sizes = table[6]
    heap = (4 if heap_sizes & 1 else 2, 4 if heap_sizes & 2 else 2, 4 if heap_sizes & 4 else 2)
    valid = u64(table, 8)
    p = 24
    rows = {}
    for tid in range(64):
        if valid >> tid & 1:
            rows[tid] = u32(table, p)
            p += 4
        else:
            rows[tid] = 0
    print("valid", hex(valid))
    print("rows", {k: v for k, v in rows.items() if v})

    sizes = {
        "TypeDefOrRef": coded_size(rows, 2, [2, 1, 27]),
        "HasConstant": coded_size(rows, 2, [4, 8, 23]),
        "HasCustomAttribute": coded_size(rows, 5, [6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44]),
        "HasFieldMarshal": coded_size(rows, 1, [4, 8]),
        "HasDeclSecurity": coded_size(rows, 2, [2, 6, 32]),
        "MemberRefParent": coded_size(rows, 3, [2, 1, 26, 6, 27]),
        "HasSemantics": coded_size(rows, 1, [20, 23]),
        "MethodDefOrRef": coded_size(rows, 1, [6, 10]),
        "MemberForwarded": coded_size(rows, 1, [4, 6]),
        "Implementation": coded_size(rows, 2, [38, 35, 39]),
        "CustomAttributeType": coded_size(rows, 3, [0, 0, 6, 10, 0]),
        "ResolutionScope": coded_size(rows, 2, [0, 26, 35, 1]),
        "TypeOrMethodDef": coded_size(rows, 1, [2, 6]),
    }

    method_rows = []
    memberrefs = {}
    for tid in range(64):
        if not rows[tid]:
            continue
        for row in range(1, rows[tid] + 1):
            p = skip_table(tid, row, rows, sizes, heap, table, p, strings, method_rows, memberrefs)

    print("\nInteresting member refs:")
    for rid, name in sorted(memberrefs.items()):
        if any(x.lower() in name.lower() for x in ["aes", "xor", "send", "tcp", "connect", "read", "write", "encrypt", "concat", "get"]):
            print(f"  {rid:05d}: {name}")

    print("\nStrings containing useful words:")
    for off in range(len(strings)):
        if off == 0 or strings[off - 1] == 0:
            s = cstr(strings, off)
            if s and any(x.lower() in s.lower() for x in [
                "chrome", "config", "skill", "key", "aes", "xor", "encrypt",
                "tcp", "connect", "send", "document", "update", "172", "8443",
            ]):
                print(f"  #Strings 0x{off:x}: {s!r}")

    if us:
        print("\nUser strings:")
        i = 1
        while i < len(us):
            try:
                ln, n = comp_uint(us, i)
            except Exception:
                break
            if ln == 0:
                i += n
                continue
            s = us_str(us, i)
            if s:
                print(f"  #US 0x{i:x}: {s!r}")
            i += n + ln

    print("\nMethods containing ldstr/call tokens:")
    for row, rva, name in method_rows:
        if rva == 0:
            continue
        # In a full PE, we would map RVA to file offset. In minidump memory,
        # the module image is paged into arbitrary places, so scan nearby raw
        # bytes by looking for method bodies separately if needed.
        print(f"  row={row:05d} rva=0x{rva:x} name={name}")


if __name__ == "__main__":
    parse(sys.argv[1], int(sys.argv[2], 0))
