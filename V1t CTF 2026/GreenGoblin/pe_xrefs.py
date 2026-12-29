import re

import capstone
import pefile


PATH = r"volout\file.0xaa083c41b650.0xaa083c5d4ae0.ImageSectionObject.GreenGoblin (1).exe.img"


def main():
    pe = pefile.PE(PATH)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    data = open(PATH, "rb").read()
    needles = [
        b"DiagnosticData",
        b"HKCU\\Software\\Policies\\Microsoft\\CloudFiles",
        b"BlockedApps",
        b"CurrentVersion\\Policies\\System",
        b"Seriously",
        b"GreenPlasma",
        b"NtCreateSymbolicLinkObject",
        b"NtOpenSection",
        b"NtDeleteKey",
        b"CfAbortOperation",
        b"ReportEventW",
        b"CreateProcessW",
        b"CreateFileMappingW",
        b"MapViewOfFile",
        b"WriteFile",
    ]

    addrs = {}
    for needle in needles:
        off = data.find(needle)
        if off >= 0:
            addrs[needle.decode(errors="ignore")] = image_base + pe.get_rva_from_offset(off)

    print("strings")
    for name, addr in addrs.items():
        print(f"{addr:#x} {name}")

    print("rdata strings")
    rdata = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".rdata")
    blob = data[rdata.PointerToRawData : rdata.PointerToRawData + rdata.SizeOfRawData]
    rbase = image_base + rdata.VirtualAddress
    for match in re.finditer(rb"[ -~]{3,}", blob):
        print(f"{rbase + match.start():#x} {match.group().decode(errors='replace')}")

    print("rdata utf16 strings")
    for match in re.finditer(rb"(?:[ -~]\x00){3,}", blob):
        raw = match.group()
        print(f"{rbase + match.start():#x} {raw.decode('utf-16le', errors='replace')}")

    text = next(s for s in pe.sections if s.Name.rstrip(b"\0") == b".text")
    code = text.get_data()
    base = image_base + text.VirtualAddress
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    def va_to_offset(va):
        return pe.get_offset_from_rva(va - image_base)

    def read_c_string(va, limit=180):
        try:
            off = va_to_offset(va)
        except Exception:
            return ""
        if off < 0 or off >= len(data):
            return ""
        out = bytearray()
        for b in data[off : off + limit]:
            if b == 0:
                break
            if b in (9, 10, 13) or 32 <= b < 127:
                out.append(b)
            else:
                return ""
        return out.decode(errors="ignore") if len(out) >= 3 else ""

    print("xrefs")
    for ins in md.disasm(code, base):
        for op in ins.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                target = ins.address + ins.size + op.mem.disp
                for name, addr in addrs.items():
                    if addr <= target < addr + max(16, len(name) + 4):
                        print(f"{ins.address:#x} {ins.mnemonic} {ins.op_str} -> {name} {target:#x}")

    print("windows")
    for start, end in [
        (image_base + 0x1440, image_base + 0x17bb),
        (image_base + 0x17bb, image_base + 0x1861),
        (image_base + 0x1861, image_base + 0x18fa),
        (image_base + 0x18fa, image_base + 0x199d),
        (image_base + 0x1900, image_base + 0x1d50),
        (image_base + 0x1d40, image_base + 0x2228),
        (image_base + 0x2200, image_base + 0x2480),
        (image_base + 0x2500, image_base + 0x27b0),
    ]:
        print(f"\n--- {start:#x}-{end:#x} ---")
        off = text.PointerToRawData + (start - base)
        chunk = data[off : off + (end - start)]
        for ins in md.disasm(chunk, start):
            note = ""
            for op in ins.operands:
                if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                    target = ins.address + ins.size + op.mem.disp
                    for name, addr in addrs.items():
                        if addr <= target < addr + max(16, len(name) + 4):
                            note = f" ; {name}+{target - addr:#x}"
                    if not note:
                        s = read_c_string(target)
                        if s:
                            note = f" ; {s!r}"
            print(f"{ins.address:#x}: {ins.mnemonic:8} {ins.op_str}{note}")


if __name__ == "__main__":
    main()
