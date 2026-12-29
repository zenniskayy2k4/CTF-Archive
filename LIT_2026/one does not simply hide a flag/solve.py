#!/usr/bin/env python3
"""Full solver for misc/one does not simply hide a flag.

Only Python's standard library is required.
"""

from __future__ import annotations

import argparse
import binascii
import io
import re
import struct
import sys
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path

PNG_SIG = b"\x89PNG\r\n\x1a\n"
ZIP_PASSWORD = b"time"  # Answer to Bilbo's first riddle.
KNOWN_FLAG_PREFIX = "LITCTF"


@dataclass
class PngChunk:
    chunk_type: bytes
    data: bytes
    offset: int
    end_offset: int


def parse_png(blob: bytes, *, verify_crc: bool = True) -> tuple[list[PngChunk], int]:
    """Parse PNG chunks and return (chunks, byte offset immediately after IEND)."""
    if not blob.startswith(PNG_SIG):
        raise ValueError("Input does not start with the PNG signature")

    chunks: list[PngChunk] = []
    pos = len(PNG_SIG)

    while pos + 12 <= len(blob):
        chunk_offset = pos
        length = struct.unpack(">I", blob[pos : pos + 4])[0]
        chunk_type = blob[pos + 4 : pos + 8]
        data_start = pos + 8
        data_end = data_start + length
        crc_end = data_end + 4

        if crc_end > len(blob):
            raise ValueError(f"Truncated PNG chunk at offset {chunk_offset}")

        data = blob[data_start:data_end]
        stored_crc = struct.unpack(">I", blob[data_end:crc_end])[0]

        if verify_crc:
            actual_crc = binascii.crc32(chunk_type)
            actual_crc = binascii.crc32(data, actual_crc) & 0xFFFFFFFF
            if stored_crc != actual_crc:
                raise ValueError(
                    f"Bad CRC for {chunk_type!r} at offset {chunk_offset}: "
                    f"stored={stored_crc:08x}, calculated={actual_crc:08x}"
                )

        chunks.append(PngChunk(chunk_type, data, chunk_offset, crc_end))
        pos = crc_end

        if chunk_type == b"IEND":
            return chunks, pos

    raise ValueError("PNG has no complete IEND chunk")


def extract_text_chunks(chunks: list[PngChunk]) -> dict[str, str]:
    """Return uncompressed PNG tEXt entries as a dictionary."""
    result: dict[str, str] = {}
    for chunk in chunks:
        if chunk.chunk_type != b"tEXt" or b"\x00" not in chunk.data:
            continue
        key, value = chunk.data.split(b"\x00", 1)
        result[key.decode("latin-1")] = value.decode("latin-1")
    return result


def extract_embedded_zip(blob: bytes, png_end: int) -> bytes:
    """Take data appended after IEND and locate its ZIP local-file header."""
    trailer = blob[png_end:]
    zip_pos = trailer.find(b"PK\x03\x04")
    if zip_pos < 0:
        raise ValueError("No ZIP local-file header found after PNG IEND")
    return trailer[zip_pos:]


def decrypt_first_zip(zip_blob: bytes, password: bytes) -> tuple[str, bytes]:
    """Extract the first regular member from the password-protected ZIP."""
    with zipfile.ZipFile(io.BytesIO(zip_blob)) as archive:
        members = [info for info in archive.infolist() if not info.is_dir()]
        if not members:
            raise ValueError("Embedded ZIP contains no regular files")
        member = members[0]
        try:
            data = archive.read(member, pwd=password)
        except RuntimeError as exc:
            raise ValueError(f"ZIP password {password!r} was rejected") from exc
        return member.filename, data


def paeth_predictor(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def unfilter_scanlines(filtered: bytes, width: int, height: int, bpp: int) -> list[bytes]:
    """Undo PNG filters for an 8-bit, non-interlaced image."""
    stride = width * bpp
    expected = height * (stride + 1)
    if len(filtered) != expected:
        raise ValueError(
            f"Unexpected decompressed size: got {len(filtered)}, expected {expected}"
        )

    rows: list[bytes] = []
    previous = bytearray(stride)
    pos = 0

    for row_index in range(height):
        filter_type = filtered[pos]
        pos += 1
        source = filtered[pos : pos + stride]
        pos += stride
        recon = bytearray(stride)

        for i, value in enumerate(source):
            left = recon[i - bpp] if i >= bpp else 0
            up = previous[i]
            up_left = previous[i - bpp] if i >= bpp else 0

            if filter_type == 0:      # None
                decoded = value
            elif filter_type == 1:    # Sub
                decoded = value + left
            elif filter_type == 2:    # Up
                decoded = value + up
            elif filter_type == 3:    # Average
                decoded = value + ((left + up) // 2)
            elif filter_type == 4:    # Paeth
                decoded = value + paeth_predictor(left, up, up_left)
            else:
                raise ValueError(
                    f"Unsupported PNG filter {filter_type} on row {row_index}"
                )

            recon[i] = decoded & 0xFF

        rows.append(bytes(recon))
        previous = recon

    return rows


def decode_rgb_png(blob: bytes) -> tuple[int, int, list[bytes]]:
    """Decode an 8-bit RGB, non-interlaced PNG into reconstructed rows."""
    chunks, _ = parse_png(blob)
    ihdr = next((c.data for c in chunks if c.chunk_type == b"IHDR"), None)
    if ihdr is None or len(ihdr) != 13:
        raise ValueError("PNG is missing a valid IHDR chunk")

    width, height, bit_depth, color_type, compression, filtering, interlace = struct.unpack(
        ">IIBBBBB", ihdr
    )

    if (bit_depth, color_type, compression, filtering, interlace) != (8, 2, 0, 0, 0):
        raise ValueError(
            "This solver expects an 8-bit RGB, non-interlaced PNG; got "
            f"bit_depth={bit_depth}, color_type={color_type}, interlace={interlace}"
        )

    compressed = b"".join(c.data for c in chunks if c.chunk_type == b"IDAT")
    if not compressed:
        raise ValueError("PNG has no IDAT data")

    filtered = zlib.decompress(compressed)
    rows = unfilter_scanlines(filtered, width, height, bpp=3)
    return width, height, rows


def bits_to_bytes_msb(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits) - 7, 8):
        value = 0
        for bit in bits[i : i + 8]:
            value = (value << 1) | bit
        out.append(value)
    return bytes(out)


def extract_hidden_message(png_blob: bytes, rows_to_read: int = 3) -> str:
    """Read red-channel LSBs from the first three rows, row-major, MSB-first."""
    width, height, rows = decode_rgb_png(png_blob)
    if height < rows_to_read:
        raise ValueError(f"Image has only {height} rows")

    bits: list[int] = []
    for y in range(rows_to_read):
        row = rows[y]
        for x in range(width):
            red = row[x * 3]
            bits.append(red & 1)

    decoded = bits_to_bytes_msb(bits)
    decoded = decoded.split(b"\x00", 1)[0]
    return decoded.decode("ascii")


def derive_vigenere_key(cipher_prefix: str, known_plain_prefix: str) -> str:
    """Derive the repeating key from ciphertext and the known flag prefix."""
    if len(cipher_prefix) < len(known_plain_prefix):
        raise ValueError("Ciphertext prefix is too short to derive a key")

    key_stream = []
    for cipher_char, plain_char in zip(cipher_prefix, known_plain_prefix):
        shift = (ord(cipher_char.upper()) - ord(plain_char.upper())) % 26
        key_stream.append(chr(ord("A") + shift))

    stream = "".join(key_stream)  # WINDWI for HQGFPN -> LITCTF

    # Find the shortest repeating period. This recovers WIND from WINDWI.
    for period in range(1, len(stream) + 1):
        if all(stream[i] == stream[i % period] for i in range(len(stream))):
            return stream[:period]
    return stream


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """Decrypt letters with Vigenere; punctuation does not consume key bytes."""
    plaintext: list[str] = []
    key_index = 0

    for char in ciphertext:
        if char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            shift = ord(key[key_index % len(key)].upper()) - ord("A")
            plaintext.append(chr((ord(char) - base - shift) % 26 + base))
            key_index += 1
        else:
            plaintext.append(char)

    return "".join(plaintext)


def solve(input_path: Path, output_dir: Path) -> str:
    original = input_path.read_bytes()
    chunks, png_end = parse_png(original)
    text = extract_text_chunks(chunks)

    print(f"[+] Input: {input_path}")
    print(f"[+] PNG ends at offset: {png_end}")
    if "Riddle" in text:
        print(f"[+] First riddle: {text['Riddle']}")
    print(f"[+] First riddle answer / ZIP password: {ZIP_PASSWORD.decode()}")

    zip_blob = extract_embedded_zip(original, png_end)
    output_dir.mkdir(parents=True, exist_ok=True)
    zip_path = output_dir / "payload.zip"
    zip_path.write_bytes(zip_blob)
    print(f"[+] Carved appended ZIP: {zip_path} ({len(zip_blob)} bytes)")

    member_name, inner_png = decrypt_first_zip(zip_blob, ZIP_PASSWORD)
    inner_path = output_dir / Path(member_name).name
    inner_path.write_bytes(inner_png)
    print(f"[+] Extracted ZIP member: {inner_path} ({len(inner_png)} bytes)")

    hidden = extract_hidden_message(inner_png)
    print("[+] Hidden LSB message:")
    print(hidden)

    cipher_match = re.search(r"^CIPHER:\s*(\S+)", hidden, flags=re.MULTILINE)
    if not cipher_match:
        raise ValueError("Could not find CIPHER: line in the hidden message")
    ciphertext = cipher_match.group(1)

    cipher_prefix = "".join(ch for ch in ciphertext if ch.isalpha())[: len(KNOWN_FLAG_PREFIX)]
    key = derive_vigenere_key(cipher_prefix, KNOWN_FLAG_PREFIX)
    print(f"[+] Derived Vigenere key from known prefix: {key}")

    flag = vigenere_decrypt(ciphertext, key)
    print(f"[+] Flag: {flag}")
    return flag


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", nargs="?", default="mordor_challenge.png")
    parser.add_argument("-o", "--output-dir", default="mordor_extracted")
    args = parser.parse_args()

    try:
        solve(Path(args.image), Path(args.output_dir))
    except (OSError, ValueError, zipfile.BadZipFile, zlib.error) as exc:
        print(f"[-] Error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
