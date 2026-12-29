#!/usr/bin/env python3
from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path


QCOW2_OFFSET_MASK = 0x00FFFFFFFFFFFE00
QCOW2_COMPRESSED = 1 << 62
QCOW2_ZERO = 1


class Qcow2Reader:
    def __init__(self, path: Path):
        self.path = path
        self.f = path.open("rb")
        hdr = self.f.read(104)
        magic, version = struct.unpack_from(">II", hdr, 0)
        if magic != 0x514649FB:
            raise ValueError("not a qcow2 image")
        if version not in (2, 3):
            raise ValueError(f"unsupported qcow2 version: {version}")

        (
            _backing_offset,
            _backing_size,
            self.cluster_bits,
            self.virtual_size,
            _crypt_method,
            self.l1_size,
            self.l1_table_offset,
            _refcount_table_offset,
            _refcount_table_clusters,
            _nb_snapshots,
            _snapshots_offset,
        ) = struct.unpack_from(">QIIQIIQQIIQ", hdr, 8)

        self.cluster_size = 1 << self.cluster_bits
        self.l2_entries = self.cluster_size // 8
        self.l2_bits = self.cluster_bits - 3

    def read_guest(self, offset: int, size: int) -> bytes:
        out = bytearray()
        while size:
            l1_index = offset >> (self.cluster_bits + self.l2_bits)
            l2_index = (offset >> self.cluster_bits) & (self.l2_entries - 1)
            in_cluster = offset & (self.cluster_size - 1)
            take = min(size, self.cluster_size - in_cluster)

            if l1_index >= self.l1_size:
                out.extend(b"\0" * take)
            else:
                self.f.seek(self.l1_table_offset + l1_index * 8)
                l1_entry = struct.unpack(">Q", self.f.read(8))[0]
                l2_offset = l1_entry & QCOW2_OFFSET_MASK

                if not l2_offset:
                    out.extend(b"\0" * take)
                else:
                    self.f.seek(l2_offset + l2_index * 8)
                    l2_entry = struct.unpack(">Q", self.f.read(8))[0]
                    if l2_entry & QCOW2_COMPRESSED:
                        raise ValueError("compressed qcow2 clusters are not supported")
                    data_offset = l2_entry & QCOW2_OFFSET_MASK
                    if (l2_entry & QCOW2_ZERO) or not data_offset:
                        out.extend(b"\0" * take)
                    else:
                        self.f.seek(data_offset + in_cluster)
                        out.extend(self.f.read(take))

            offset += take
            size -= take
        return bytes(out)


def apply_ntfs_fixup(record: bytes) -> bytes | None:
    if len(record) < 1024 or record[:4] not in (b"FILE", b"BAAD"):
        return None

    record = bytearray(record)
    usa_offset, usa_count = struct.unpack_from("<HH", record, 4)
    usa_end = usa_offset + 2 + 2 * (usa_count - 1)
    if usa_end > len(record):
        return None

    replacements = record[usa_offset + 2 : usa_end]
    for i in range(usa_count - 1):
        sector_end = (i + 1) * 512 - 2
        record[sector_end : sector_end + 2] = replacements[i * 2 : i * 2 + 2]
    return bytes(record)


def iter_attrs(record: bytes):
    pos = struct.unpack_from("<H", record, 20)[0]
    while pos + 8 <= len(record):
        attr_type = struct.unpack_from("<I", record, pos)[0]
        if attr_type == 0xFFFFFFFF:
            break

        attr_len = struct.unpack_from("<I", record, pos + 4)[0]
        if attr_len < 16 or pos + attr_len > len(record):
            break

        nonresident = record[pos + 8]
        name_len = record[pos + 9]
        name_off = struct.unpack_from("<H", record, pos + 10)[0]
        attr_name = ""
        if name_len:
            raw = record[pos + name_off : pos + name_off + name_len * 2]
            attr_name = raw.decode("utf-16le", errors="ignore")

        yield attr_type, nonresident, attr_name, record[pos : pos + attr_len]
        pos += attr_len


def parse_filename_attr(value: bytes) -> tuple[int, str] | None:
    if len(value) < 66:
        return None
    parent_ref = struct.unpack_from("<Q", value, 0)[0] & 0xFFFFFFFFFFFF
    name_len = value[64]
    name = value[66 : 66 + name_len * 2].decode("utf-16le", errors="ignore")
    return parent_ref, name


def parse_dataruns(run_data: bytes) -> list[tuple[int | None, int]]:
    runs: list[tuple[int | None, int]] = []
    pos = 0
    lcn = 0
    while pos < len(run_data) and run_data[pos] != 0:
        header = run_data[pos]
        pos += 1
        length_size = header & 0x0F
        offset_size = header >> 4

        length = int.from_bytes(run_data[pos : pos + length_size], "little")
        pos += length_size

        if offset_size == 0:
            runs.append((None, length))
            continue

        delta = int.from_bytes(run_data[pos : pos + offset_size], "little", signed=True)
        pos += offset_size
        lcn += delta
        runs.append((lcn, length))
    return runs


def read_runs(qcow: Qcow2Reader, part_offset: int, cluster_size: int, size: int, runs) -> bytes:
    out = bytearray()
    for lcn, length in runs:
        need = min(length * cluster_size, size - len(out))
        if need <= 0:
            break
        if lcn is None:
            out.extend(b"\0" * need)
        else:
            out.extend(qcow.read_guest(part_offset + lcn * cluster_size, need))
    return bytes(out[:size])


def get_unnamed_data(record: bytes):
    for attr_type, nonresident, attr_name, attr in iter_attrs(record):
        if attr_type != 0x80 or attr_name:
            continue

        if nonresident:
            run_off = struct.unpack_from("<H", attr, 32)[0]
            real_size = struct.unpack_from("<Q", attr, 48)[0]
            return real_size, parse_dataruns(attr[run_off:])

        value_len = struct.unpack_from("<I", attr, 16)[0]
        value_off = struct.unpack_from("<H", attr, 20)[0]
        return value_len, attr[value_off : value_off + value_len]

    return None


def extract_file_from_ntfs(qcow: Qcow2Reader, wanted_name: str) -> tuple[bytes, str]:
    mbr = qcow.read_guest(0, 512)
    if mbr[510:512] != b"\x55\xaa":
        raise ValueError("bad MBR signature")

    part_lba = None
    for i in range(4):
        entry = mbr[446 + i * 16 : 446 + (i + 1) * 16]
        part_type = entry[4]
        start_lba = struct.unpack_from("<I", entry, 8)[0]
        if part_type == 0x07:
            part_lba = start_lba
            break
    if part_lba is None:
        raise ValueError("NTFS partition not found")

    part_offset = part_lba * 512
    vbr = qcow.read_guest(part_offset, 512)
    if vbr[3:11] != b"NTFS    ":
        raise ValueError("NTFS boot sector not found")

    bytes_per_sector = struct.unpack_from("<H", vbr, 11)[0]
    sectors_per_cluster = vbr[13]
    cluster_size = bytes_per_sector * sectors_per_cluster
    mft_lcn = struct.unpack_from("<Q", vbr, 48)[0]
    clusters_per_record = struct.unpack_from("<b", vbr, 64)[0]
    record_size = 2 ** (-clusters_per_record) if clusters_per_record < 0 else clusters_per_record * cluster_size

    record0 = apply_ntfs_fixup(qcow.read_guest(part_offset + mft_lcn * cluster_size, record_size))
    if record0 is None:
        raise ValueError("failed to parse $MFT record")

    mft_data = get_unnamed_data(record0)
    if mft_data is None or isinstance(mft_data[1], bytes):
        raise ValueError("failed to parse nonresident $MFT data")
    mft_size, mft_runs = mft_data
    mft = read_runs(qcow, part_offset, cluster_size, mft_size, mft_runs)

    names_by_record: dict[int, tuple[int, str]] = {}
    target_record = None
    for record_id in range(len(mft) // record_size):
        raw = mft[record_id * record_size : (record_id + 1) * record_size]
        record = apply_ntfs_fixup(raw)
        if record is None:
            continue

        found_names = []
        for attr_type, nonresident, _attr_name, attr in iter_attrs(record):
            if attr_type != 0x30 or nonresident:
                continue
            value_len = struct.unpack_from("<I", attr, 16)[0]
            value_off = struct.unpack_from("<H", attr, 20)[0]
            parsed = parse_filename_attr(attr[value_off : value_off + value_len])
            if parsed:
                found_names.append(parsed)

        if found_names:
            names_by_record[record_id] = max(found_names, key=lambda item: len(item[1]))

        if any(name.lower() == wanted_name.lower() for _parent, name in found_names):
            target_record = record_id
            break

    if target_record is None:
        raise ValueError(f"{wanted_name} not found in MFT")

    record = apply_ntfs_fixup(mft[target_record * record_size : (target_record + 1) * record_size])
    assert record is not None
    data_attr = get_unnamed_data(record)
    if data_attr is None:
        raise ValueError(f"{wanted_name} has no unnamed $DATA")

    size, data_or_runs = data_attr
    if isinstance(data_or_runs, bytes):
        file_data = data_or_runs[:size]
    else:
        file_data = read_runs(qcow, part_offset, cluster_size, size, data_or_runs)

    path_parts = []
    cur = target_record
    seen = set()
    while cur in names_by_record and cur not in seen:
        seen.add(cur)
        parent, name = names_by_record[cur]
        path_parts.append(name)
        cur = parent
        if cur == 5:
            break
    ntfs_path = "/" + "/".join(reversed(path_parts))
    return file_data, ntfs_path


def pe_symbol_file_offset(pe: bytes, symbol_name: str) -> int:
    e_lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    if pe[e_lfanew : e_lfanew + 4] != b"PE\0\0":
        raise ValueError("not a PE file")

    coff = e_lfanew + 4
    num_sections = struct.unpack_from("<H", pe, coff + 2)[0]
    symtab_ptr = struct.unpack_from("<I", pe, coff + 8)[0]
    num_symbols = struct.unpack_from("<I", pe, coff + 12)[0]
    opt_size = struct.unpack_from("<H", pe, coff + 16)[0]

    section_table = coff + 20 + opt_size
    sections = []
    for i in range(num_sections):
        off = section_table + i * 40
        name = pe[off : off + 8].split(b"\0", 1)[0].decode(errors="ignore")
        raw_ptr = struct.unpack_from("<I", pe, off + 20)[0]
        sections.append((name, raw_ptr))

    strtab = symtab_ptr + num_symbols * 18
    pos = symtab_ptr
    i = 0
    while i < num_symbols:
        entry = pe[pos : pos + 18]
        raw_name = entry[:8]
        if raw_name[:4] == b"\0\0\0\0":
            str_off = struct.unpack_from("<I", raw_name, 4)[0]
            end = pe.find(b"\0", strtab + str_off)
            name = pe[strtab + str_off : end].decode(errors="ignore")
        else:
            name = raw_name.split(b"\0", 1)[0].decode(errors="ignore")

        value = struct.unpack_from("<I", entry, 8)[0]
        section_number = struct.unpack_from("<h", entry, 12)[0]
        aux_count = entry[17]
        if name == symbol_name:
            if section_number <= 0:
                raise ValueError(f"{symbol_name} is not section-relative")
            return sections[section_number - 1][1] + value

        pos += 18 * (1 + aux_count)
        i += 1 + aux_count

    raise ValueError(f"symbol not found: {symbol_name}")


def decode_flag_from_exe(exe: bytes) -> tuple[str, bytes]:
    mbr_off = pe_symbol_file_offset(exe, "_mbrcode")
    mbr_code = exe[mbr_off : mbr_off + 512]
    if len(mbr_code) != 512 or mbr_code[510:512] != b"\x55\xaa":
        raise ValueError("_mbrcode does not look like an MBR sector")

    enc = mbr_code[0x1EB : 0x1EB + 0x13]
    flag = bytes((b - 0x0D) & 0xFF for b in enc).decode()
    return flag, mbr_code


def save_artifact(path: Path, data: bytes) -> Path:
    if path.exists() and path.read_bytes() == data:
        return path

    try:
        path.write_bytes(data)
        return path
    except PermissionError:
        fallback = path.with_name(path.stem + ".extracted" + path.suffix)
        fallback.write_bytes(data)
        return fallback


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("image", nargs="?", default="V1t_win2k_disk.qcow2")
    parser.add_argument("--out-dir", default="analysis_out")
    args = parser.parse_args()

    image = Path(args.image)
    if not image.exists():
        image = Path(__file__).resolve().parent / args.image
    out_dir = Path(args.out_dir)
    if not out_dir.is_absolute():
        out_dir = image.resolve().parent / out_dir
    out_dir.mkdir(exist_ok=True)

    qcow = Qcow2Reader(image)
    exe, ntfs_path = extract_file_from_ntfs(qcow, "eEyeBootRoot2005.exe")
    flag, mbr_code = decode_flag_from_exe(exe)

    exe_path = save_artifact(out_dir / "eEyeBootRoot2005.exe", exe)
    mbr_path = save_artifact(out_dir / "exe_mbrcode.bin", mbr_code)

    print(f"[+] extracted: {ntfs_path}")
    print(f"[+] saved exe: {exe_path}")
    print(f"[+] saved mbr: {mbr_path}")
    print(f"[+] exe sha256: {hashlib.sha256(exe).hexdigest()}")
    print(f"[+] mbr sha256: {hashlib.sha256(mbr_code).hexdigest()}")
    print(f"[+] flag: {flag}")


if __name__ == "__main__":
    main()
