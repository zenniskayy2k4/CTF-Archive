#!/usr/bin/env python3
"""
extract_tables.py - static table dumper for V1T CTF 2026 / Herd Mentality.

Usage:
  python3 extract_tables.py --herd Herd.exe --orch Orchestrator.exe --out herd_tables.h
  python3 extract_tables.py --herd Herd.exe --orch Orchestrator.exe --json herd_tables.json

The script DOES NOT execute the PE files. It only parses PE headers and reads raw
bytes at the virtual addresses used by the decompiled code.
"""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path
from typing import Dict, List, Tuple


class PEImage:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        if self.data[:2] != b"MZ":
            raise ValueError(f"{self.path}: not an MZ/PE file")

        self.pe_off = struct.unpack_from("<I", self.data, 0x3C)[0]
        if self.data[self.pe_off:self.pe_off + 4] != b"PE\0\0":
            raise ValueError(f"{self.path}: bad PE signature")

        self.num_sections = struct.unpack_from("<H", self.data, self.pe_off + 6)[0]
        self.opt_size = struct.unpack_from("<H", self.data, self.pe_off + 20)[0]
        opt = self.pe_off + 24
        magic = struct.unpack_from("<H", self.data, opt)[0]
        if magic != 0x20B:
            raise ValueError(f"{self.path}: expected PE32+ x64, got optional header magic {magic:#x}")
        self.image_base = struct.unpack_from("<Q", self.data, opt + 24)[0]

        self.sections: List[Tuple[str, int, int, int, int]] = []
        sec_off = opt + self.opt_size
        for i in range(self.num_sections):
            off = sec_off + 40 * i
            name = self.data[off:off + 8].split(b"\0", 1)[0].decode("ascii", "replace")
            virtual_size, virtual_address, raw_size, raw_ptr = struct.unpack_from("<IIII", self.data, off + 8)
            self.sections.append((name, virtual_address, virtual_size, raw_size, raw_ptr))

    def va_to_offset(self, va: int) -> int:
        rva = va - self.image_base
        for name, sec_va, virt_size, raw_size, raw_ptr in self.sections:
            span = max(virt_size, raw_size)
            if sec_va <= rva < sec_va + span:
                delta = rva - sec_va
                if delta >= raw_size:
                    raise ValueError(f"{self.path}: VA {va:#x} is in virtual tail of {name}, no raw bytes")
                return raw_ptr + delta
        raise ValueError(f"{self.path}: VA {va:#x} not covered by sections")

    def read_va(self, va: int, size: int) -> bytes:
        off = self.va_to_offset(va)
        return self.data[off:off + size]


def u32_list(blob: bytes) -> List[int]:
    if len(blob) % 4:
        raise ValueError("u32 table size must be divisible by 4")
    return list(struct.unpack("<" + "I" * (len(blob) // 4), blob))


def c_array_u8(name: str, blob: bytes, cols: int = 16) -> str:
    lines = [f"static const uint8_t {name}[{len(blob)}] = {{"]
    for i in range(0, len(blob), cols):
        chunk = blob[i:i + cols]
        lines.append("    " + ", ".join(f"0x{x:02x}" for x in chunk) + ("," if i + cols < len(blob) else ""))
    lines.append("};")
    return "\n".join(lines)


def c_array_u32(name: str, vals: List[int], cols: int = 6) -> str:
    lines = [f"static const uint32_t {name}[{len(vals)}] = {{"]
    for i in range(0, len(vals), cols):
        chunk = vals[i:i + cols]
        lines.append("    " + ", ".join(f"0x{x:08x}u" for x in chunk) + ("," if i + cols < len(vals) else ""))
    lines.append("};")
    return "\n".join(lines)


def extract(herd_path: str | Path, orch_path: str | Path) -> Dict[str, object]:
    herd = PEImage(herd_path)
    orch = PEImage(orch_path)

    # Names/addresses come from the decompiled functions:
    #   Herd: sub_140001440, sub_1400022F0, sub_1400011F0
    #   Orchestrator: sub_1400011A0
    byte_tables = {
        "byte_1400226B0": (herd, 0x1400226B0, 128),  # shard length bytes at +96 plus stage table prefix
        "byte_140022718": (herd, 0x140022718, 64),   # crown rule table, 7 bytes per crown
        "byte_140022750": (herd, 0x140022750, 96),   # stage-1 encoded material
        "byte_140022870": (herd, 0x140022870, 96),   # stage-0 encoded material
        "byte_1400227FC": (herd, 0x1400227FC, 128),  # rumor/decoy material used by sub_140001D20
    }
    dword_tables = {
        "dword_1400227B0": (herd, 0x1400227B0, 19),  # step table for status buckets
        "unk_1400228D0":   (herd, 0x1400228D0, 3),   # bucket counts [10,15,20]
        "dword_140022FC8": (orch, 0x140022FC8, 6),   # Orchestrator stage-key table
    }

    out: Dict[str, object] = {"meta": {
        "herd": str(Path(herd_path)),
        "orch": str(Path(orch_path)),
        "herd_image_base": herd.image_base,
        "orch_image_base": orch.image_base,
    }}
    for name, (img, va, size) in byte_tables.items():
        out[name] = list(img.read_va(va, size))
    for name, (img, va, count) in dword_tables.items():
        out[name] = u32_list(img.read_va(va, 4 * count))
    return out


def emit_header(tables: Dict[str, object]) -> str:
    parts = [
        "/* Auto-generated by extract_tables.py. Do not edit by hand. */",
        "#ifndef HERD_TABLES_H",
        "#define HERD_TABLES_H",
        "#include <stdint.h>",
        "",
    ]
    for name in ["byte_1400226B0", "byte_140022718", "byte_140022750", "byte_140022870", "byte_1400227FC"]:
        parts.append(c_array_u8(name, bytes(tables[name])))
        parts.append("")
    for name in ["dword_1400227B0", "unk_1400228D0", "dword_140022FC8"]:
        parts.append(c_array_u32(name, list(tables[name])))
        parts.append("")
    parts.append("#endif /* HERD_TABLES_H */\n")
    return "\n".join(parts)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--herd", default="Herd.exe", help="path to Herd.exe")
    ap.add_argument("--orch", default="Orchestrator.exe", help="path to Orchestrator.exe")
    ap.add_argument("--out", default="herd_tables.h", help="write C header here")
    ap.add_argument("--json", default=None, help="optional JSON output path")
    args = ap.parse_args()

    tables = extract(args.herd, args.orch)
    Path(args.out).write_text(emit_header(tables), encoding="utf-8")
    print(f"[+] wrote {args.out}")

    if args.json:
        Path(args.json).write_text(json.dumps(tables, indent=2), encoding="utf-8")
        print(f"[+] wrote {args.json}")

    # Small sanity check: rule bytes must decode to the known crown requirements.
    def ror8(x: int, n: int) -> int:
        x &= 0xFF
        n &= 7
        return ((x >> n) | ((x << (8 - n)) & 0xFF)) & 0xFF if n else x

    rt = tables["byte_140022718"]
    print("[+] decoded rules:")
    for crown in range(6):
        base = 7 * crown
        v6 = (29 * crown) & 0xFF
        cnt = (((v6 - 89) & 0xFF) ^ ror8(rt[base], (crown % 5) + 1))
        cnt = (cnt - 3 * crown - 3) & 0xFF
        if cnt > 2:
            cnt = 0
        rules = []
        for j in range(cnt):
            b = 3 * j
            row = []
            for k in (1, 2, 3):
                val = (((v6 + 37 * (b + k) - 89) & 0xFF) ^ ror8(rt[base + b + k], ((b + k + crown) % 5) + 1))
                val = (val - (crown + 1) * (b + k + 3)) & 0xFF
                if k == 3 and val > 4:
                    val = 4
                row.append(val)
            rules.append(tuple(row))
        print(f"    KING {crown + 1}: {rules}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
