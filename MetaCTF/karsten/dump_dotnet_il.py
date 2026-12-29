#!/usr/bin/env python3
import struct
import sys


def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]


class PE:
    def __init__(self, data):
        self.data = data
        pe = u32(data, 0x3C)
        self.pe = pe
        self.num_sections = u16(data, pe + 6)
        opt = pe + 24
        self.opt = opt
        self.magic = u16(data, opt)
        self.image_base = u32(data, opt + 28)
        self.sections = []
        sect = opt + u16(data, pe + 20)
        for i in range(self.num_sections):
            off = sect + 40 * i
            name = data[off:off+8].rstrip(b"\0").decode(errors="replace")
            vsize, va, rsize, raw = struct.unpack_from("<IIII", data, off + 8)
            self.sections.append((name, va, max(vsize, rsize), raw, rsize))

    def rva_to_off(self, rva):
        for name, va, vsize, raw, rsize in self.sections:
            if va <= rva < va + vsize:
                return raw + (rva - va)
        return rva


def read_cstr(b, o):
    e = b.find(b"\0", o)
    if e < 0:
        e = len(b)
    return b[o:e].decode(errors="replace")


def read_compressed_uint(b, o):
    x = b[o]
    if x & 0x80 == 0:
        return x, 1
    if x & 0xC0 == 0x80:
        return ((x & 0x3F) << 8) | b[o+1], 2
    return ((x & 0x1F) << 24) | (b[o+1] << 16) | (b[o+2] << 8) | b[o+3], 4


def read_user_string(us, idx):
    if idx == 0 or idx >= len(us):
        return ""
    ln, n = read_compressed_uint(us, idx)
    raw = us[idx+n:idx+n+ln]
    if raw and raw[-1] in (0, 1):
        raw = raw[:-1]
    try:
        return raw.decode("utf-16le")
    except UnicodeDecodeError:
        return raw.hex()


def table_rows(valid, rows_bytes):
    rows = {}
    o = 0
    for tid in range(64):
        if (valid >> tid) & 1:
            rows[tid] = u32(rows_bytes, o)
            o += 4
        else:
            rows[tid] = 0
    return rows, o


def coded_index_size(rows, tag_bits, table_ids):
    max_rows = max(rows[t] for t in table_ids)
    return 2 if max_rows < (1 << (16 - tag_bits)) else 4


def simple_index_size(rows, tid):
    return 2 if rows[tid] < 0x10000 else 4


def idx(b, o, size):
    return (u16(b, o), o + 2) if size == 2 else (u32(b, o), o + 4)


def main(path):
    data = open(path, "rb").read()
    pe = PE(data)
    data_dir = pe.opt + (112 if pe.magic == 0x20B else 96)
    cli_rva, cli_size = struct.unpack_from("<II", data, data_dir + 14 * 8)
    cli = pe.rva_to_off(cli_rva)
    meta_rva, meta_size = struct.unpack_from("<II", data, cli + 8)
    meta = pe.rva_to_off(meta_rva)
    version_len = u32(data, meta + 12)
    streams_off = meta + 16 + ((version_len + 3) & ~3)
    nstreams = u16(data, streams_off + 2)
    o = streams_off + 4
    streams = {}
    for _ in range(nstreams):
        off = u32(data, o)
        size = u32(data, o + 4)
        name_off = o + 8
        name = read_cstr(data, name_off)
        o = name_off + len(name) + 1
        o = (o + 3) & ~3
        streams[name] = data[meta + off:meta + off + size]

    tables = streams.get("#~") or streams.get("#-")
    strings = streams["#Strings"]
    blob = streams["#Blob"]
    us = streams["#US"]
    heap_sizes = tables[6]
    str_sz = 4 if heap_sizes & 1 else 2
    guid_sz = 4 if heap_sizes & 2 else 2
    blob_sz = 4 if heap_sizes & 4 else 2
    valid = struct.unpack_from("<Q", tables, 8)[0]
    rows, rows_len = table_rows(valid, tables[24:])
    p = 24 + rows_len

    # Metadata table IDs.
    MODULE, TYPEREF, TYPEDEF, FIELD, METHODDEF, PARAM, MEMBERREF = 0, 1, 2, 4, 6, 8, 10
    CONSTANT, CUSTOMATTR, FIELDMARSHAL, DECLSEC, CLASSLAYOUT, FIELDLAYOUT = 11, 12, 13, 14, 15, 16
    STANDALONESIG, EVENTMAP, EVENT, PROPERTYMAP, PROPERTY, METHODSEM = 17, 18, 20, 21, 23, 24
    METHODIMPL, MODULEREF, TYPESPEC, IMPLMAP, FIELDRVA, ASSEMBLY = 25, 26, 27, 28, 29, 32
    ASSEMBLYREF, NESTEDCLASS = 35, 41

    sizes = {}
    sizes["TypeDefOrRef"] = coded_index_size(rows, 2, [TYPEDEF, TYPEREF, TYPESPEC])
    sizes["HasConstant"] = coded_index_size(rows, 2, [FIELD, PARAM, PROPERTY])
    sizes["HasCustomAttribute"] = coded_index_size(rows, 5, [METHODDEF, FIELD, TYPEREF, TYPEDEF, PARAM, 9, 10, MODULEREF, DECLSEC, PROPERTY, EVENT, STANDALONESIG, MODULEREF, TYPESPEC, ASSEMBLY, ASSEMBLYREF, 36, 37, 38, 39, 40, 42, 44])
    sizes["HasFieldMarshal"] = coded_index_size(rows, 1, [FIELD, PARAM])
    sizes["HasDeclSecurity"] = coded_index_size(rows, 2, [TYPEDEF, METHODDEF, ASSEMBLY])
    sizes["MemberRefParent"] = coded_index_size(rows, 3, [TYPEDEF, TYPEREF, MODULEREF, METHODDEF, TYPESPEC])
    sizes["HasSemantics"] = coded_index_size(rows, 1, [EVENT, PROPERTY])
    sizes["MethodDefOrRef"] = coded_index_size(rows, 1, [METHODDEF, MEMBERREF])
    sizes["MemberForwarded"] = coded_index_size(rows, 1, [FIELD, METHODDEF])
    sizes["Implementation"] = coded_index_size(rows, 2, [38, ASSEMBLYREF, 39])
    sizes["CustomAttributeType"] = coded_index_size(rows, 3, [0, 0, METHODDEF, MEMBERREF, 0])
    sizes["ResolutionScope"] = coded_index_size(rows, 2, [MODULE, MODULEREF, ASSEMBLYREF, TYPEREF])

    table_start = {}
    method_rows = []
    memberref_rows = {}

    def skip(n):
        nonlocal p
        p += n

    for tid in range(64):
        if not ((valid >> tid) & 1):
            continue
        table_start[tid] = p
        for rid in range(1, rows[tid] + 1):
            if tid == MODULE:
                skip(2 + str_sz + guid_sz*3)
            elif tid == TYPEREF:
                skip(sizes["ResolutionScope"] + str_sz + str_sz)
            elif tid == TYPEDEF:
                skip(4 + str_sz + str_sz + sizes["TypeDefOrRef"] + simple_index_size(rows, FIELD) + simple_index_size(rows, METHODDEF))
            elif tid == FIELD:
                skip(2 + str_sz + blob_sz)
            elif tid == METHODDEF:
                rva = u32(tables, p); impl = u16(tables, p+4); flags = u16(tables, p+6)
                name_i = u16(tables, p+8) if str_sz == 2 else u32(tables, p+8)
                sig_o = p+8+str_sz
                sig_i = u16(tables, sig_o) if blob_sz == 2 else u32(tables, sig_o)
                method_rows.append((rid, rva, read_cstr(strings, name_i), sig_i))
                skip(8 + str_sz + blob_sz + simple_index_size(rows, PARAM))
            elif tid == PARAM:
                skip(4 + str_sz)
            elif tid == MEMBERREF:
                skip(sizes["MemberRefParent"])
                name_i = u16(tables, p) if str_sz == 2 else u32(tables, p)
                skip(str_sz)
                sig_i = u16(tables, p) if blob_sz == 2 else u32(tables, p)
                skip(blob_sz)
                memberref_rows[rid] = read_cstr(strings, name_i)
            elif tid == CONSTANT:
                skip(2 + sizes["HasConstant"] + blob_sz)
            elif tid == CUSTOMATTR:
                skip(sizes["HasCustomAttribute"] + sizes["CustomAttributeType"] + blob_sz)
            elif tid == FIELDMARSHAL:
                skip(sizes["HasFieldMarshal"] + blob_sz)
            elif tid == DECLSEC:
                skip(2 + sizes["HasDeclSecurity"] + blob_sz)
            elif tid == CLASSLAYOUT:
                skip(6 + simple_index_size(rows, TYPEDEF))
            elif tid == FIELDLAYOUT:
                skip(4 + simple_index_size(rows, FIELD))
            elif tid == STANDALONESIG:
                skip(blob_sz)
            elif tid == EVENTMAP:
                skip(simple_index_size(rows, TYPEDEF) + simple_index_size(rows, EVENT))
            elif tid == EVENT:
                skip(2 + str_sz + sizes["TypeDefOrRef"])
            elif tid == PROPERTYMAP:
                skip(simple_index_size(rows, TYPEDEF) + simple_index_size(rows, PROPERTY))
            elif tid == PROPERTY:
                skip(2 + str_sz + blob_sz)
            elif tid == METHODSEM:
                skip(2 + simple_index_size(rows, METHODDEF) + sizes["HasSemantics"])
            elif tid == METHODIMPL:
                skip(simple_index_size(rows, TYPEDEF) + sizes["MethodDefOrRef"]*2)
            elif tid == MODULEREF:
                skip(str_sz)
            elif tid == TYPESPEC:
                skip(blob_sz)
            elif tid == IMPLMAP:
                skip(2 + sizes["MemberForwarded"] + str_sz + simple_index_size(rows, MODULEREF))
            elif tid == FIELDRVA:
                skip(4 + simple_index_size(rows, FIELD))
            elif tid == ASSEMBLY:
                skip(16 + blob_sz + str_sz + str_sz)
            elif tid == ASSEMBLYREF:
                skip(12 + blob_sz + str_sz + str_sz + blob_sz)
            elif tid == NESTEDCLASS:
                skip(simple_index_size(rows, TYPEDEF)*2)
            else:
                raise SystemExit(f"Unhandled metadata table {tid} rows={rows[tid]}")

    print("Methods:")
    for rid, rva, name, sig in method_rows:
        print(f"  {rid:02d} RVA={rva:08x} {name}")
    print()

    def token_name(tok):
        table = tok >> 24
        rid = tok & 0xFFFFFF
        if table == 0x0A:
            return f"MemberRef {rid}:{memberref_rows.get(rid, '?')}"
        if table == 0x70:
            return f"US:{read_user_string(us, rid)!r}"
        return f"tok:{tok:08x}"

    for rid, rva, name, sig in method_rows:
        if rva == 0:
            continue
        off = pe.rva_to_off(rva)
        first = data[off]
        if first & 3 == 2:
            code_size = first >> 2
            code_off = off + 1
        else:
            flags_size = u16(data, off)
            hdr_dwords = flags_size >> 12
            code_size = u32(data, off + 4)
            code_off = off + hdr_dwords * 4
        code = data[code_off:code_off+code_size]
        print(f"\n== {name} rid={rid} rva={rva:08x} code_size={code_size} ==")
        i = 0
        while i < len(code):
            pos = i
            op = code[i]; i += 1
            if op == 0x72:  # ldstr
                tok = u32(code, i); i += 4
                print(f"{pos:04x}: ldstr {token_name(tok)}")
            elif op in (0x28, 0x6F, 0x73, 0x7E, 0x80, 0x8C, 0x74):  # token operand
                tok = u32(code, i); i += 4
                opname = {0x28:"call",0x6F:"callvirt",0x73:"newobj",0x7E:"ldsfld",0x80:"stsfld",0x8C:"box",0x74:"castclass"}[op]
                print(f"{pos:04x}: {opname} {token_name(tok)}")
            elif op in (0x20,):  # ldc.i4
                val = u32(code, i); i += 4
                print(f"{pos:04x}: ldc.i4 {val}")
            elif op in (0x1F,):  # ldc.i4.s
                val = struct.unpack_from("b", code, i)[0]; i += 1
                print(f"{pos:04x}: ldc.i4.s {val}")
            elif op in (0x2B, 0x2C, 0x2D):  # short branch
                val = struct.unpack_from("b", code, i)[0]; i += 1
                print(f"{pos:04x}: br.s({op:02x}) {val:+d}")
            elif op in (0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E):
                val = struct.unpack_from("<i", code, i)[0]; i += 4
                print(f"{pos:04x}: branch({op:02x}) {val:+d}")
            elif op in (0x11, 0x12, 0x13, 0xFE):
                if op == 0xFE:
                    op2 = code[i]; i += 1
                    print(f"{pos:04x}: fe {op2:02x}")
                else:
                    val = code[i]; i += 1
                    print(f"{pos:04x}: varop({op:02x}) {val}")
            elif op == 0x45:  # switch
                n = u32(code, i); i += 4 + 4*n
                print(f"{pos:04x}: switch {n}")
            else:
                print(f"{pos:04x}: op {op:02x}")


if __name__ == "__main__":
    main(sys.argv[1])
