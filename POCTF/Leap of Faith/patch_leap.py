#!/usr/bin/env python3
"""Raise Leap of Faith's local jump impulse without changing auth code.

Usage, from the folder containing the Linux game binary and credential ZIP:
    python3 patch_leap.py POCTF2026-GH001.x86_64 leap-of-faith-credentials-team-515.zip

Creates POCTF2026-GH001-patched.x86_64 and extracts game.token/team.key beside it.
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import struct
import sys
import zipfile
from pathlib import Path

OLD_JUMP = 17.5
NEW_JUMP = 40.0
GODOT_MAGIC = b"GDPC"


def zstd_compress(data: bytes, level: int = 3) -> bytes:
    z = ctypes.CDLL("libzstd.so.1")
    z.ZSTD_compressBound.restype = ctypes.c_size_t
    z.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
    z.ZSTD_compress.restype = ctypes.c_size_t
    z.ZSTD_compress.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
    z.ZSTD_isError.restype = ctypes.c_uint
    z.ZSTD_isError.argtypes = [ctypes.c_size_t]
    cap = z.ZSTD_compressBound(len(data))
    dst = ctypes.create_string_buffer(cap)
    src = ctypes.create_string_buffer(data)
    n = z.ZSTD_compress(dst, cap, src, len(data), level)
    if z.ZSTD_isError(n):
        raise RuntimeError("zstd compression failed")
    return dst.raw[:n]


def zstd_decompress(data: bytes, expected_size: int) -> bytes:
    z = ctypes.CDLL("libzstd.so.1")
    z.ZSTD_decompress.restype = ctypes.c_size_t
    z.ZSTD_decompress.argtypes = [ctypes.c_void_p, ctypes.c_size_t,
                                  ctypes.c_void_p, ctypes.c_size_t]
    z.ZSTD_isError.restype = ctypes.c_uint
    z.ZSTD_isError.argtypes = [ctypes.c_size_t]
    dst = ctypes.create_string_buffer(expected_size)
    src = ctypes.create_string_buffer(data)
    n = z.ZSTD_decompress(dst, expected_size, src, len(data))
    if z.ZSTD_isError(n) or n != expected_size:
        raise RuntimeError("zstd decompression failed or returned wrong size")
    return dst.raw[:n]


def unpack_jump_float(script: bytes) -> tuple[bytearray, int]:
    """Parse the GDSC constant table and locate the 17.5 float constant."""
    if script[:4] != b"GDSC" or struct.unpack_from("<I", script, 4)[0] != 101:
        raise RuntimeError("unexpected compiled GDScript format")
    raw_size = struct.unpack_from("<I", script, 8)[0]
    raw = bytearray(zstd_decompress(script[12:], raw_size))
    id_count, const_count, _line_count, _token_count = struct.unpack_from("<4I", raw)
    p = 16
    for _ in range(id_count):
        n = struct.unpack_from("<I", raw, p)[0]
        p += 4 + 4 * n

    hits: list[int] = []
    for _ in range(const_count):
        header = struct.unpack_from("<I", raw, p)[0]
        p += 4
        typ, flags = header & 0xFF, (header >> 16) & 0xFF
        if typ == 0:
            continue
        if typ == 1:
            p += 4
        elif typ == 2:
            p += 8 if flags & 1 else 4
        elif typ == 3:
            fmt = "<d" if flags & 1 else "<f"
            width = struct.calcsize(fmt)
            value = struct.unpack_from(fmt, raw, p)[0]
            if value == OLD_JUMP:
                hits.append(p)
            p += width
        elif typ in (4, 21):
            n = struct.unpack_from("<I", raw, p)[0]
            p += 4
            p = (p + n + 3) & ~3
        else:
            raise RuntimeError(f"unsupported Variant type {typ} in constants")

    if len(hits) != 1:
        raise RuntimeError(f"expected one {OLD_JUMP} constant, found {len(hits)}")
    struct.pack_into("<f", raw, hits[0], NEW_JUMP)
    patched = script[:8] + struct.pack("<I", len(raw)) + zstd_compress(bytes(raw))
    return bytearray(patched), len(raw)


def patch_binary(src: Path, dst: Path) -> None:
    data = bytearray(src.read_bytes())
    candidates = []
    pos = 0
    while True:
        pos = data.find(GODOT_MAGIC, pos)
        if pos < 0:
            break
        if pos + 40 <= len(data):
            version, major, minor, patch = struct.unpack_from("<4I", data, pos + 4)
            if (version, major, minor, patch) == (4, 4, 7, 1):
                candidates.append(pos)
        pos += 1
    if len(candidates) != 1:
        raise RuntimeError(f"expected one Godot 4.7.1 PCK header, found {len(candidates)}")
    pck = candidates[0]
    file_base, dir_offset = struct.unpack_from("<QQ", data, pck + 24)
    dpos = pck + dir_offset
    count = struct.unpack_from("<I", data, dpos)[0]
    dpos += 4
    found = None
    for _ in range(count):
        entry = dpos
        n = struct.unpack_from("<I", data, dpos)[0]
        dpos += 4
        name = bytes(data[dpos:dpos + n]).decode("utf-8").rstrip("\0")
        dpos += n
        ofs, size = struct.unpack_from("<QQ", data, dpos)
        md5_pos = dpos + 16
        dpos += 16 + 16 + 4
        if name == "player.gdc":
            found = (ofs, size, md5_pos)
    if found is None:
        raise RuntimeError("player.gdc not found in PCK directory")

    ofs, old_size, md5_pos = found
    abs_pos = pck + file_base + ofs
    old_script = bytes(data[abs_pos:abs_pos + old_size])
    new_script, _ = unpack_jump_float(old_script)
    if len(new_script) > old_size:
        raise RuntimeError("patched script grew beyond its original PCK slot")
    data[abs_pos:abs_pos + len(new_script)] = new_script
    struct.pack_into("<Q", data, md5_pos - 8, len(new_script))
    data[md5_pos:md5_pos + 16] = hashlib.md5(new_script).digest()
    dst.write_bytes(data)
    dst.chmod(dst.stat().st_mode | 0o111)
    print(f"Patched jump_velocity: {OLD_JUMP} -> {NEW_JUMP}")
    print(f"Updated player.gdc ({old_size} -> {len(new_script)} bytes), MD5 refreshed")
    print(f"Wrote {dst}")


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit(f"Usage: {sys.argv[0]} GAME.x86_64 credentials.zip")
    game = Path(sys.argv[1]).resolve()
    archive = Path(sys.argv[2]).resolve()
    output = game.with_name("POCTF2026-GH001-patched.x86_64")
    patch_binary(game, output)
    with zipfile.ZipFile(archive) as zf:
        for name in ("game.token", "team.key"):
            output.with_name(name).write_bytes(zf.read(name))
    print("Extracted game.token and team.key beside the patched binary.")
    print(f"Run: ./{output.name}")


if __name__ == "__main__":
    main()
