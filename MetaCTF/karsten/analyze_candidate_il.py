#!/usr/bin/env python3
import struct
import sys


def u16(b, o): return struct.unpack_from("<H", b, o)[0]
def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def u64(b, o): return struct.unpack_from("<Q", b, o)[0]
def i32(b, o): return struct.unpack_from("<i", b, o)[0]


def cstr(b, o):
    e = b.find(b"\0", o)
    return b[o:e].decode(errors="replace") if e >= 0 else ""


def idx_size(rows, tid): return 2 if rows.get(tid, 0) < 0x10000 else 4
def coded_size(rows, bits, tids):
    return 2 if max(rows.get(t, 0) for t in tids) < (1 << (16 - bits)) else 4


def get_idx(b, o, sz): return u16(b, o) if sz == 2 else u32(b, o)


def parse_meta(data, meta):
    version_len = u32(data, meta + 12)
    sp = meta + 16 + ((version_len + 3) & ~3)
    count = u16(data, sp + 2)
    o = sp + 4
    streams = {}
    for _ in range(count):
        off = u32(data, o); size = u32(data, o + 4)
        no = o + 8; name = cstr(data, no)
        o = (no + len(name) + 1 + 3) & ~3
        streams[name] = data[meta + off:meta + off + size]

    table = streams.get("#~") or streams.get("#-")
    strings = streams["#Strings"]
    user_strings = streams.get("#US", b"")
    heap_sizes = table[6]
    str_sz = 4 if heap_sizes & 1 else 2
    guid_sz = 4 if heap_sizes & 2 else 2
    blob_sz = 4 if heap_sizes & 4 else 2
    valid = u64(table, 8)
    p = 24
    rows = {}
    for tid in range(64):
        if valid >> tid & 1:
            rows[tid] = u32(table, p); p += 4
        else:
            rows[tid] = 0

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

    method_rows = {}
    memberrefs = {}
    fields = {}
    types = {}

    def skip(tid, row, p):
        MODULE, TYPEREF, TYPEDEF, FIELD, METHODDEF, PARAM, INTERFACEIMPL, MEMBERREF = 0, 1, 2, 4, 6, 8, 9, 10
        CONSTANT, CUSTOMATTR, FIELDMARSHAL, DECLSEC, CLASSLAYOUT, FIELDLAYOUT = 11, 12, 13, 14, 15, 16
        STANDALONESIG, EVENTMAP, EVENT, PROPERTYMAP, PROPERTY, METHODSEM = 17, 18, 20, 21, 23, 24
        METHODIMPL, MODULEREF, TYPESPEC, IMPLMAP, FIELDRVA, ASSEMBLY = 25, 26, 27, 28, 29, 32
        ASSEMBLYREF, FILE, EXPORTEDTYPE, MANIFESTRESOURCE, NESTEDCLASS, GENERICPARAM = 35, 38, 39, 40, 41, 42
        METHODSPEC, GENERICPARAMCONSTRAINT = 43, 44
        if tid == MODULE: return p + 2 + str_sz + guid_sz * 3
        if tid == TYPEREF: return p + sizes["ResolutionScope"] + str_sz + str_sz
        if tid == TYPEDEF:
            name_i = get_idx(table, p + 4, str_sz)
            ns_i = get_idx(table, p + 4 + str_sz, str_sz)
            types[row] = (cstr(strings, ns_i), cstr(strings, name_i))
            return p + 4 + str_sz + str_sz + sizes["TypeDefOrRef"] + idx_size(rows, FIELD) + idx_size(rows, METHODDEF)
        if tid == FIELD:
            name_i = get_idx(table, p + 2, str_sz)
            fields[row] = cstr(strings, name_i)
            return p + 2 + str_sz + blob_sz
        if tid == METHODDEF:
            rva = u32(table, p)
            name_i = get_idx(table, p + 8, str_sz)
            method_rows[row] = (rva, cstr(strings, name_i))
            return p + 8 + str_sz + blob_sz + idx_size(rows, PARAM)
        if tid == PARAM: return p + 4 + str_sz
        if tid == INTERFACEIMPL: return p + idx_size(rows, TYPEDEF) + sizes["TypeDefOrRef"]
        if tid == MEMBERREF:
            q = p + sizes["MemberRefParent"]
            name_i = get_idx(table, q, str_sz)
            memberrefs[row] = cstr(strings, name_i)
            return q + str_sz + blob_sz
        if tid == CONSTANT: return p + 2 + sizes["HasConstant"] + blob_sz
        if tid == CUSTOMATTR: return p + sizes["HasCustomAttribute"] + sizes["CustomAttributeType"] + blob_sz
        if tid == FIELDMARSHAL: return p + sizes["HasFieldMarshal"] + blob_sz
        if tid == DECLSEC: return p + 2 + sizes["HasDeclSecurity"] + blob_sz
        if tid == CLASSLAYOUT: return p + 6 + idx_size(rows, TYPEDEF)
        if tid == FIELDLAYOUT: return p + 4 + idx_size(rows, FIELD)
        if tid == STANDALONESIG: return p + blob_sz
        if tid == EVENTMAP: return p + idx_size(rows, TYPEDEF) + idx_size(rows, EVENT)
        if tid == EVENT: return p + 2 + str_sz + sizes["TypeDefOrRef"]
        if tid == PROPERTYMAP: return p + idx_size(rows, TYPEDEF) + idx_size(rows, PROPERTY)
        if tid == PROPERTY: return p + 2 + str_sz + blob_sz
        if tid == METHODSEM: return p + 2 + idx_size(rows, METHODDEF) + sizes["HasSemantics"]
        if tid == METHODIMPL: return p + idx_size(rows, TYPEDEF) + sizes["MethodDefOrRef"] * 2
        if tid == MODULEREF: return p + str_sz
        if tid == TYPESPEC: return p + blob_sz
        if tid == IMPLMAP: return p + 2 + sizes["MemberForwarded"] + str_sz + idx_size(rows, MODULEREF)
        if tid == FIELDRVA: return p + 4 + idx_size(rows, FIELD)
        if tid == ASSEMBLY: return p + 16 + blob_sz + str_sz + str_sz
        if tid == ASSEMBLYREF: return p + 12 + blob_sz + str_sz + str_sz + blob_sz
        if tid == FILE: return p + 4 + str_sz + blob_sz
        if tid == EXPORTEDTYPE: return p + 8 + str_sz + str_sz + sizes["Implementation"]
        if tid == MANIFESTRESOURCE: return p + 8 + str_sz + sizes["Implementation"]
        if tid == NESTEDCLASS: return p + idx_size(rows, TYPEDEF) * 2
        if tid == GENERICPARAM: return p + 4 + sizes["TypeOrMethodDef"] + str_sz
        if tid == METHODSPEC: return p + sizes["MethodDefOrRef"] + blob_sz
        if tid == GENERICPARAMCONSTRAINT: return p + idx_size(rows, GENERICPARAM) + sizes["TypeDefOrRef"]
        raise RuntimeError(tid)

    for tid in range(64):
        for row in range(1, rows.get(tid, 0) + 1):
            p = skip(tid, row, p)
    return method_rows, memberrefs, fields, types, user_strings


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


def pe_sections(data):
    if data[:2] != b"MZ":
        return []
    pe = u32(data, 0x3c)
    if data[pe:pe + 4] != b"PE\0\0":
        return []
    nsects = u16(data, pe + 6)
    opt_size = u16(data, pe + 20)
    sec_o = pe + 24 + opt_size
    sections = []
    for i in range(nsects):
        o = sec_o + i * 40
        name = data[o:o + 8].split(b"\0", 1)[0].decode(errors="replace")
        vsize = u32(data, o + 8)
        va = u32(data, o + 12)
        raw_size = u32(data, o + 16)
        raw_ptr = u32(data, o + 20)
        sections.append((name, va, max(vsize, raw_size), raw_ptr, raw_size))
    return sections


def rva_to_raw(sections, rva):
    for name, va, vsize, raw_ptr, raw_size in sections:
        if va <= rva < va + vsize:
            return raw_ptr + (rva - va)
    return rva


def method_body(data, off):
    first = data[off]
    if first & 0x3 == 0x2:
        return data[off + 1: off + 1 + (first >> 2)]
    flags = u16(data, off)
    hdr = (flags >> 12) * 4
    size = u32(data, off + 4)
    return data[off + hdr: off + hdr + size]


def method_body_range(data, off, next_off):
    max_end = min(len(data), next_off if next_off and next_off > off else off + 0x800)
    if off >= len(data):
        return b""
    if off + 12 <= max_end:
        flags = u16(data, off)
        hdr_dwords = flags >> 12
        size = u32(data, off + 4)
        if (flags & 0x3) == 0x3 and 3 <= hdr_dwords <= 4 and off + hdr_dwords * 4 + size <= max_end:
            return data[off + hdr_dwords * 4:off + hdr_dwords * 4 + size]
    return data[off:max_end]


OPNAMES = {
    0x00: "nop", 0x02: "ldarg.0", 0x03: "ldarg.1", 0x04: "ldarg.2", 0x05: "ldarg.3",
    0x06: "ldloc.0", 0x07: "ldloc.1", 0x08: "ldloc.2", 0x09: "ldloc.3",
    0x0A: "stloc.0", 0x0B: "stloc.1", 0x0C: "stloc.2", 0x0D: "stloc.3",
    0x0E: "ldarg.s", 0x0F: "ldarga.s", 0x10: "starg.s", 0x11: "ldloc.s", 0x12: "ldloca.s", 0x13: "stloc.s",
    0x14: "ldnull", 0x15: "ldc.i4.m1", 0x16: "ldc.i4.0", 0x17: "ldc.i4.1", 0x18: "ldc.i4.2", 0x19: "ldc.i4.3",
    0x1A: "ldc.i4.4", 0x1B: "ldc.i4.5", 0x1C: "ldc.i4.6", 0x1D: "ldc.i4.7", 0x1E: "ldc.i4.8",
    0x20: "ldc.i4", 0x21: "ldc.i8", 0x22: "ldc.r4", 0x23: "ldc.r8",
    0x25: "dup", 0x26: "pop", 0x28: "call", 0x2A: "ret", 0x2B: "br.s", 0x2C: "brfalse.s", 0x2D: "brtrue.s",
    0x2E: "beq.s", 0x2F: "bge.s", 0x30: "bgt.s", 0x31: "ble.s", 0x32: "blt.s", 0x33: "bne.un.s",
    0x38: "br", 0x39: "brfalse", 0x3A: "brtrue", 0x3B: "beq", 0x3C: "bge", 0x3D: "bgt", 0x3E: "ble", 0x3F: "blt",
    0x58: "add", 0x59: "sub", 0x5A: "mul", 0x5B: "div", 0x5F: "and", 0x60: "or", 0x61: "xor", 0x62: "shl", 0x63: "shr",
    0x45: "switch", 0x46: "ldind.i1", 0x47: "ldind.u1", 0x48: "ldind.i2", 0x49: "ldind.u2", 0x4A: "ldind.i4",
    0x4B: "ldind.u4", 0x4C: "ldind.i8", 0x4D: "ldind.i", 0x4E: "ldind.r4", 0x4F: "ldind.r8",
    0x50: "ldind.ref", 0x51: "stind.ref", 0x52: "stind.i1", 0x53: "stind.i2", 0x54: "stind.i4",
    0x55: "stind.i8", 0x56: "stind.r4", 0x57: "stind.r8",
    0x65: "neg", 0x66: "not", 0x67: "conv.i1", 0x68: "conv.i2", 0x69: "conv.i4", 0x6A: "conv.i8",
    0x6B: "conv.r4", 0x6C: "conv.r8", 0x6D: "conv.u4", 0x6E: "conv.u8",
    0x6F: "callvirt", 0x70: "cpobj", 0x71: "ldobj", 0x72: "ldstr", 0x73: "newobj", 0x74: "castclass",
    0x75: "isinst", 0x76: "conv.r.un", 0x79: "unbox", 0x7A: "throw", 0x7B: "ldfld", 0x7C: "ldflda",
    0x7D: "stfld", 0x7E: "ldsfld", 0x7F: "ldsflda", 0x80: "stsfld", 0x8D: "newarr", 0x8E: "ldlen", 0x95: "stelem.i1",
    0x8F: "ldelema", 0x90: "ldelem.i1", 0x91: "ldelem.u1", 0x92: "ldelem.i2", 0x93: "ldelem.u2",
    0x94: "ldelem.i4", 0x96: "stelem.i2", 0x97: "stelem.i4", 0x98: "ldelem.i8", 0x99: "ldelem.i",
    0x9A: "ldelem.r4", 0x9B: "ldelem.r8", 0x9C: "ldelem.ref", 0x9D: "stelem.i", 0x9E: "stelem.i1",
    0x9F: "stelem.i2", 0xA0: "stelem.i4", 0xA1: "stelem.i8", 0xA2: "stelem.r4", 0xA3: "stelem.r8",
    0xA4: "stelem.ref", 0xA5: "ldelem", 0xA6: "stelem", 0xA7: "unbox.any", 0xA8: "conv.ovf.i1.un",
    0xB6: "conv.ovf.u2.un", 0xB7: "conv.ovf.u4.un", 0xB8: "conv.ovf.u8.un", 0xB9: "conv.ovf.i.un",
    0xBA: "conv.ovf.u.un", 0xC2: "refanyval", 0xC3: "ckfinite", 0xC6: "mkrefany", 0xD0: "ldtoken",
    0xD1: "conv.u2", 0xD2: "conv.u1", 0xD3: "conv.i", 0xD4: "conv.ovf.i", 0xD5: "conv.ovf.u",
    0xD6: "add.ovf", 0xD7: "add.ovf.un", 0xD8: "mul.ovf", 0xD9: "mul.ovf.un", 0xDA: "sub.ovf",
    0xDB: "sub.ovf.un", 0xDC: "endfinally", 0xDD: "leave", 0xDE: "leave.s", 0xFE: "prefix",
}


def tok_name(tok, methods, memberrefs, fields, user_strings):
    table = tok >> 24
    rid = tok & 0xffffff
    if table == 0x06:
        return "MethodDef:%d:%s" % (rid, methods.get(rid, (0, "?"))[1])
    if table == 0x0A:
        return "MemberRef:%d:%s" % (rid, memberrefs.get(rid, "?"))
    if table == 0x04:
        return "Field:%d:%s" % (rid, fields.get(rid, "?"))
    if table == 0x70:
        return "US:%x:%r" % (rid, us_str(user_strings, rid))
    return "tok:%08x" % tok


def disasm(code, methods, memberrefs, fields, user_strings):
    out = []
    i = 0
    while i < len(code):
        pos = i; op = code[i]; i += 1
        name = OPNAMES.get(op, "op_%02x" % op)
        operand = ""
        if op in (0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x1F):
            operand = str(code[i]); i += 1
        elif op == 0x20:
            operand = str(i32(code, i)); i += 4
        elif op == 0x21:
            operand = str(struct.unpack_from("<q", code, i)[0]); i += 8
        elif op in (0x28, 0x6F, 0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x79, 0x7B, 0x7C, 0x7D, 0x7E, 0x7F, 0x80, 0x8D, 0x8F, 0xA5, 0xA6, 0xA7, 0xC2, 0xC6, 0xD0):
            tok = u32(code, i); i += 4
            operand = tok_name(tok, methods, memberrefs, fields, user_strings)
        elif op == 0x45:
            n = u32(code, i); i += 4
            if i + 4 * n > len(code):
                operand = f"<truncated switch {n}>"
                out.append((pos, name, operand))
                break
            vals = []
            for _ in range(n):
                vals.append("%+d" % i32(code, i))
                i += 4
            operand = ",".join(vals)
        elif op in range(0x2B, 0x34):
            operand = "%+d" % struct.unpack_from("b", code, i)[0]; i += 1
        elif op in range(0x38, 0x40):
            operand = "%+d" % i32(code, i); i += 4
        elif op == 0xFE:
            op2 = code[i]; i += 1
            name = "fe_%02x" % op2
            if op2 in (0x01, 0x02, 0x03, 0x04, 0x05, 0x09, 0x0A, 0x0B, 0x0C):
                tok = u32(code, i); i += 4
                operand = tok_name(tok, methods, memberrefs, fields, user_strings)
            elif op2 in (0x11, 0x12):
                operand = str(i32(code, i)); i += 4
        out.append((pos, name, operand))
    return out


def main(path, meta_off):
    data = open(path, "rb").read()
    sections = pe_sections(data)
    methods, memberrefs, fields, types, user_strings = parse_meta(data, meta_off)
    interesting = {"Connect", "GetStream", "Write", "WriteLine", "ToByte", "Concat", "Sleep", "VirtualProtect", "TcpClient", "Encrypt", "Decrypt", "Create", "ReadAllBytes", "config", "SkillBit", "172", "8443", "Crypto", "AES"}
    print("Sections:")
    for name, va, vsize, raw_ptr, raw_size in sections:
        print(f"  {name:8s} va=0x{va:x} vsize=0x{vsize:x} raw=0x{raw_ptr:x} raw_size=0x{raw_size:x}")
    method_items = sorted(methods.items())
    raw_offsets = []
    for rid, (rva, name) in method_items:
        raw_offsets.append(rva if "--identity-rva" in sys.argv else rva_to_raw(sections, rva))
    for idx, (rid, (rva, name)) in enumerate(method_items):
        off = rva if "--identity-rva" in sys.argv else rva_to_raw(sections, rva)
        if not rva or off >= len(data):
            continue
        try:
            if "--range-body" in sys.argv:
                next_off = min([x for x in raw_offsets if x > off], default=off + 0x800)
                code = method_body_range(data, off, next_off)
            else:
                code = method_body(data, off)
        except Exception:
            continue
        if len(code) > 0x4000:
            continue
        try:
            ins = disasm(code, methods, memberrefs, fields, user_strings)
        except Exception:
            continue
        text = "\n".join(f"{p:04x}: {n} {o}".rstrip() for p, n, o in ins)
        if "--all" in sys.argv or any(x in text for x in interesting) or (0x5e00 <= rva <= 0x6400) or (0x7400 <= rva <= 0x7800):
            print(f"\n== Method row {rid} RVA 0x{rva:x} raw=0x{off:x} name={name} size={len(code)} ==")
            print(text[:12000])


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2], 0))
