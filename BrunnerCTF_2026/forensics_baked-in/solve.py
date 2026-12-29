#!/usr/bin/env python3
"""Solve BrunnerCTF 2026 - Baked In.

The challenge stores the encrypted blob in an ODS document and the AES
implementation/key in a payload that is only recoverable from Linux tmpfs
page-cache in mem.dump.  This script automates both extractions.

Dependencies for the full run:
  - Sleuth Kit (fls, icat)
  - Volatility 3 with a matching Linux ISF symbol directory
  - openssl

For a quick rerun after carving, use --ods and --payload directly.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path


PARTITION_OFFSET = 2048
ODS_TOKEN_RE = re.compile(rb"([A-Za-z0-9+/]{32})\s*</")
FLAG_RE = re.compile(rb"brunner\{[^}\r\n]+\}")


def need(tool: str) -> str:
    path = shutil.which(tool)
    if not path:
        raise RuntimeError(f"required command not found: {tool}")
    return path


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(command, check=True, **kwargs)
    except FileNotFoundError as exc:
        raise RuntimeError(f"required command not found: {command[0]}") from exc
    except subprocess.CalledProcessError as exc:
        rendered = " ".join(command)
        raise RuntimeError(f"command failed ({exc.returncode}): {rendered}") from exc


def list_ods(disk: Path) -> list[tuple[int, str]]:
    fls = need("fls")
    result = run([fls, "-r", "-p", "-o", str(PARTITION_OFFSET), str(disk)],
                 capture_output=True, text=True)
    entries: list[tuple[int, str]] = []
    for line in result.stdout.splitlines():
        match = re.match(r"^\S+\s+(\d+):\s+(.*)$", line)
        if not match:
            continue
        inode, path = int(match.group(1)), match.group(2)
        if path.lower().endswith((".ods", ".ods.bak")):
            entries.append((inode, path))
    return entries


def tokens_from_ods(path: Path) -> tuple[bytes, str] | None:
    try:
        with zipfile.ZipFile(path) as archive:
            metadata = archive.read("meta.xml")
            # The title and subject each end in a 32-character Base64 token.
            tokens = ODS_TOKEN_RE.findall(metadata)
    except (OSError, zipfile.BadZipFile, KeyError):
        return None

    if len(tokens) < 2:
        return None
    try:
        ciphertext = base64.b64decode(b"".join(tokens[-2:]), validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(ciphertext) != 48:
        return None
    return ciphertext, path.name


def carve_ciphertext(disk: Path, temp: Path) -> bytes:
    icat = need("icat")
    for index, (inode, path) in enumerate(list_ods(disk)):
        candidate = temp / f"candidate-{index}.ods"
        with candidate.open("wb") as output:
            run([icat, "-o", str(PARTITION_OFFSET), str(disk), str(inode)],
                stdout=output)
        result = tokens_from_ods(candidate)
        if result:
            ciphertext, name = result
            print(f"[+] ODS: inode {inode} ({path}; {name})")
            return ciphertext
    raise RuntimeError("no ODS containing the two encrypted metadata tokens was found")


def make_physical_memory(elf_path: Path, output: Path) -> None:
    """Convert the ELF core's PT_LOAD physical segments to a sparse raw file."""
    with elf_path.open("rb") as source:
        header = source.read(64)
        if header[:4] != b"\x7fELF" or header[4] != 2 or header[5] != 1:
            raise RuntimeError("mem.dump is not an ELF64 little-endian core")
        # Read the ELF program-header fields explicitly.
        phoff = struct.unpack_from("<Q", header, 32)[0]
        phentsize = struct.unpack_from("<H", header, 54)[0]
        phnum = struct.unpack_from("<H", header, 56)[0]
        source.seek(phoff)
        headers = source.read(phentsize * phnum)

        with output.open("wb") as raw:
            for index in range(phnum):
                entry = headers[index * phentsize:(index + 1) * phentsize]
                if len(entry) < 56:
                    continue
                p_type, _, p_offset, _, p_paddr, p_filesz, p_memsz, _ = struct.unpack(
                    "<IIQQQQQQ", entry[:56]
                )
                if p_type != 1 or p_filesz == 0:
                    continue
                source.seek(p_offset)
                remaining = p_filesz
                raw.seek(p_paddr)
                while remaining:
                    chunk = source.read(min(16 * 1024 * 1024, remaining))
                    if not chunk:
                        raise RuntimeError("short PT_LOAD segment in mem.dump")
                    raw.write(chunk)
                    remaining -= len(chunk)
                if p_memsz > p_filesz:
                    raw.seek(p_paddr + p_memsz - 1)
                    raw.write(b"\0")


def recover_payload(mem_dump: Path, symbols: Path, volatility: str, temp: Path) -> Path:
    raw_memory = temp / "mem.raw"
    print("[*] Building sparse physical-memory layer...")
    make_physical_memory(mem_dump, raw_memory)

    output_dir = temp / "recoverfs"
    output_dir.mkdir()
    command = [
        volatility, "-q", "-o", str(output_dir), "-f", str(raw_memory),
        "-s", str(symbols), "linux.pagecache.RecoverFs", "--tmpfs-only",
    ]
    print("[*] Recovering tmpfs page-cache (this can take a few minutes)...")
    run(command)

    archives = sorted(output_dir.glob("*.tar.gz"))
    if not archives:
        raise RuntimeError("Volatility did not produce a recovered filesystem tarball")
    with tarfile.open(archives[-1], "r:gz") as archive:
        names = [name for name in archive.getnames()
                 if name.endswith("/tmp/.gnome-scache")]
        if not names:
            raise RuntimeError("/tmp/.gnome-scache was not found in recovered tmpfs")
        payload = temp / "gnome-scache"
        member = archive.extractfile(names[0])
        if member is None:
            raise RuntimeError("could not extract recovered payload")
        with payload.open("wb") as output:
            shutil.copyfileobj(member, output)
    print(f"[+] Recovered payload: {payload} ({payload.stat().st_size} bytes)")
    return payload


def pe_size(data: bytes, offset: int) -> int | None:
    if offset + 0x40 > len(data) or data[offset:offset + 2] != b"MZ":
        return None
    e_lfanew = struct.unpack_from("<I", data, offset + 0x3C)[0]
    pe = offset + e_lfanew
    if pe + 24 > len(data) or data[pe:pe + 4] != b"PE\0\0":
        return None
    sections = struct.unpack_from("<H", data, pe + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    section_table = pe + 24 + optional_size
    if sections == 0 or sections > 96 or section_table + sections * 40 > len(data):
        return None
    end = section_table
    for index in range(sections):
        section = section_table + index * 40
        raw_size, raw_offset = struct.unpack_from("<II", data, section + 16)
        end = max(end, raw_offset + raw_size)
    if end <= 0 or offset + end > len(data):
        return None
    return end


def find_helper_dll(payload: Path, temp: Path) -> Path:
    data = payload.read_bytes()
    position = 0
    while True:
        position = data.find(b"MZ", position)
        if position < 0:
            break
        size = pe_size(data, position)
        if size:
            candidate = data[position:position + size]
            if (b"gnome-cache-helper.dll" in candidate and
                    b"AesDecrypt" in candidate and
                    (b"Br0nn3rB4k3ryK3y" in candidate or
                     "Br0nn3rB4k3ryK3y".encode("utf-16le") in candidate)):
                dll = temp / "gnome-cache-helper.dll"
                dll.write_bytes(candidate)
                print(f"[+] Helper DLL found at payload offset 0x{position:x}")
                return dll
        position += 2
    raise RuntimeError("embedded gnome-cache-helper.dll was not found")


def decrypt(ciphertext: bytes, helper: Path) -> bytes:
    helper_bytes = helper.read_bytes()
    key_ascii = b"Br0nn3rB4k3ryK3y"
    iv_ascii = b"CTF2026BrunnerIV"
    key_match = (re.search(re.escape(key_ascii), helper_bytes) or
                 re.search(re.escape(key_ascii.decode().encode("utf-16le")), helper_bytes))
    iv_match = (re.search(re.escape(iv_ascii), helper_bytes) or
                re.search(re.escape(iv_ascii.decode().encode("utf-16le")), helper_bytes))
    if not key_match or not iv_match:
        raise RuntimeError("AES key/IV strings were not found in helper DLL")

    key = key_match.group(0)
    iv = iv_match.group(0)
    if b"\0" in key:
        key = key[::2]
    if b"\0" in iv:
        iv = iv[::2]

    openssl = need("openssl")
    result = run([
        openssl, "enc", "-d", "-aes-128-cbc",
        "-K", key.hex(), "-iv", iv.hex(),
    ], input=ciphertext, capture_output=True)
    return result.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disk", type=Path, help="disk.E01")
    parser.add_argument("--mem", type=Path, help="mem.dump")
    parser.add_argument("--symbols", type=Path,
                        help="Volatility3 Linux ISF symbol directory")
    parser.add_argument("--vol", default="vol", help="Volatility3 executable")
    parser.add_argument("--ods", type=Path,
                        help="already-carved ODS; skips Sleuth Kit")
    parser.add_argument("--payload", type=Path,
                        help="already-recovered /tmp/.gnome-scache; skips Volatility")
    args = parser.parse_args()

    try:
        with tempfile.TemporaryDirectory(prefix="baked-in-") as work:
            workdir = Path(work)
            if args.ods:
                ods_result = tokens_from_ods(args.ods)
                if not ods_result:
                    raise RuntimeError(f"no valid encrypted tokens in {args.ods}")
                ciphertext = ods_result[0]
                print(f"[+] ODS: {args.ods}")
            else:
                if not args.disk:
                    parser.error("--disk is required unless --ods is supplied")
                ciphertext = carve_ciphertext(args.disk, workdir)

            if args.payload:
                payload = args.payload
            else:
                if not args.mem or not args.symbols:
                    parser.error("--mem and --symbols are required unless --payload is supplied")
                payload = recover_payload(args.mem, args.symbols, args.vol, workdir)

            helper = find_helper_dll(payload, workdir)
            plaintext = decrypt(ciphertext, helper)
            flag = FLAG_RE.search(plaintext)
            if not flag:
                raise RuntimeError(f"decryption did not produce a flag: {plaintext!r}")
            print(f"[+] Flag: {flag.group().decode()}")
            return 0
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"[-] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
