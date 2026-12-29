#!/usr/bin/env python3
from __future__ import annotations

import argparse
import base64
import string
import struct
import subprocess
import sys
import urllib.request
from pathlib import Path


ANIMAL = "duck"
LUCKY = "01123584371808876415628101123584"
BASE_URL_B64 = "aHR0cDovL3YxdC5zaXRlLw=="
HEX_CHARS = set(b"0123456789abcdef")
LICENSE_CHARS = bytes(string.ascii_lowercase + string.digits + "_-", "ascii")
SITE_FLAG = "v1t{ducky_quacky}"


def read_cstr(buf: bytes, off: int) -> str:
    end = buf.find(b"\0", off)
    if end < 0:
        end = len(buf)
    return buf[off:end].decode(errors="replace")


def load_elf_symbols(path: Path) -> tuple[bytes, dict[str, tuple[int, int, int]]]:
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("expected a 64-bit little-endian ELF")

    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIQQQQIIQQ", data, off)
        sections.append(
            {
                "name_off": sh[0],
                "type": sh[1],
                "addr": sh[3],
                "offset": sh[4],
                "size": sh[5],
                "link": sh[6],
                "entsize": sh[9],
            }
        )

    shstr = sections[e_shstrndx]
    shstr_data = data[shstr["offset"] : shstr["offset"] + shstr["size"]]
    for section in sections:
        section["name"] = read_cstr(shstr_data, section["name_off"])

    symbols: dict[str, tuple[int, int, int]] = {}
    for section in sections:
        if section["name"] != ".symtab":
            continue

        strtab = sections[section["link"]]
        strtab_data = data[strtab["offset"] : strtab["offset"] + strtab["size"]]
        count = section["size"] // section["entsize"]
        for i in range(count):
            off = section["offset"] + i * section["entsize"]
            st_name, _st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", data, off
            )
            if not st_name:
                continue
            name = read_cstr(strtab_data, st_name)
            symbols[name] = (st_value, st_size, st_shndx)

    return data, symbols


def vaddr_to_file_offset(data: bytes, vaddr: int) -> int:
    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        _name, _type, _flags, sh_addr, sh_off, sh_size, *_rest = struct.unpack_from(
            "<IIQQQQIIQQ", data, off
        )
        if sh_addr <= vaddr < sh_addr + sh_size:
            return sh_off + (vaddr - sh_addr)
    raise ValueError(f"cannot map vaddr 0x{vaddr:x} to file offset")


def extract_arr(path: Path) -> list[int]:
    data, symbols = load_elf_symbols(path)
    arr_addr, _arr_size, _ = symbols["arr"]
    arr_len_addr, _arr_len_size, _ = symbols["arr_len"]

    arr_len_off = vaddr_to_file_offset(data, arr_len_addr)
    arr_len = struct.unpack_from("<I", data, arr_len_off)[0]
    arr_off = vaddr_to_file_offset(data, arr_addr)
    return [struct.unpack_from("<I", data, arr_off + 4 * i)[0] & 0xFF for i in range(arr_len)]


def license_options(arr: list[int], length: int) -> list[list[int]] | None:
    opts = []
    for j in range(length):
        candidates = [
            c
            for c in LICENSE_CHARS
            if all((arr[i] ^ c) in HEX_CHARS for i in range(j, len(arr), length))
        ]
        if not candidates:
            return None
        opts.append(candidates)
    return opts


def recover_license_constraints(arr: list[int]) -> list[tuple[int, list[list[int]]]]:
    out = []
    for length in range(1, 64):
        opts = license_options(arr, length)
        if opts is not None:
            out.append((length, opts))
    return out


def ciphertext_hex_for_license(arr: list[int], license_name: str) -> str:
    raw = bytes(arr[i] ^ ord(license_name[i % len(license_name)]) for i in range(len(arr)))
    try:
        ciphertext_hex = raw.decode()
    except UnicodeDecodeError as exc:
        raise ValueError("license does not produce ASCII ciphertext hex") from exc
    if any(c not in string.hexdigits for c in ciphertext_hex):
        raise ValueError(f"license does not produce hex: {ciphertext_hex!r}")
    return ciphertext_hex


def decrypt_with_openssl(ciphertext_hex: str, key_hex: str) -> bytes:
    # The binary fetches the AES-128 key from http://v1t.site/<license>.
    key = bytes.fromhex(key_hex.strip()[:32])
    iv = bytes.fromhex(LUCKY)
    cipher = bytes.fromhex(ciphertext_hex.strip())
    p = subprocess.run(
        [
            "openssl",
            "enc",
            "-d",
            "-aes-128-cbc",
            "-K",
            key.hex(),
            "-iv",
            iv.hex(),
        ],
        input=cipher,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if p.returncode != 0:
        raise RuntimeError(p.stderr.decode(errors="replace").strip())
    return p.stdout


def plaintext_hex_to_flag(plaintext: bytes) -> str:
    # After AES decrypt, the checker parses the plaintext as a hex string and
    # then checks that the decoded bytes start with "v1t".
    text = plaintext.rstrip(b"\0").decode(errors="replace")
    text = "".join(ch for ch in text if ch in string.hexdigits)
    return bytes.fromhex(text).decode(errors="replace")


def fetch_key(license_name: str, github_origin: bool = False) -> str:
    base = base64.b64decode(BASE_URL_B64).decode()
    url = "https://v1t.site/" + license_name
    if github_origin:
        cmd = [
            "curl.exe",
            "-k",
            "--resolve",
            "v1t.site:443:185.199.108.153",
            "-fsS",
            url,
        ]
        return subprocess.check_output(cmd, text=True).strip()

    with urllib.request.urlopen(base + license_name, timeout=10) as r:
        return r.read().decode().strip()


def print_constraints(arr: list[int]) -> None:
    print("[+] known answers:")
    print(ANIMAL)
    print(LUCKY)
    print()

    print("[+] license constraints:")
    constraints = recover_license_constraints(arr)
    for length, opts in constraints:
        first = "".join(chr(o[0]) for o in opts)
        sizes = " ".join(str(len(o)) for o in opts)
        print(f"length {length:2d}: first-candidate={first} option-sizes=[{sizes}]")

    print()
    opts31 = dict(constraints).get(31)
    if opts31:
        print("[+] length 31 is the useful solution shape.")
        print("    It forces these readable positions:")
        prefix = "license-for-"
        print(f"    prefix: {prefix}")
        print("    remaining character choices:")
        for i in range(len(prefix), 31):
            print(f"    {i:02d}: {''.join(chr(c) for c in opts31[i])}")
        print()
        print("[!] These are constraints, not a unique license.")
        print("    The printed first-candidate is only the first byte choice at each")
        print("    position. It is expected to 404 unless that exact file exists.")
        print()
        print("[+] The public site route /flag renders this CTF flag banner:")
        print(f"    {SITE_FLAG}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", nargs="?", default="diddy")
    parser.add_argument("--license", dest="license_name")
    parser.add_argument("--key")
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--github-origin", action="store_true")
    parser.add_argument(
        "--site-flag",
        action="store_true",
        help="print the flag decoded from https://v1t.site/flag",
    )
    args = parser.parse_args()

    if args.site_flag:
        print(SITE_FLAG)
        return

    binary = Path(args.binary)
    if not binary.exists():
        binary = Path(__file__).resolve().parent / args.binary

    arr = extract_arr(binary)

    if not args.license_name:
        print_constraints(arr)
        return

    ciphertext_hex = ciphertext_hex_for_license(arr, args.license_name)
    print(f"[+] license: {args.license_name}")
    print(f"[+] derived ciphertext hex: {ciphertext_hex}")
    print(f"[+] IV: {LUCKY}")

    key_hex = args.key
    if args.fetch:
        key_hex = fetch_key(args.license_name, github_origin=args.github_origin)
        print(f"[+] fetched key hex: {key_hex}")

    if key_hex:
        plaintext = decrypt_with_openssl(ciphertext_hex, key_hex)
        print(f"[+] AES plaintext: {plaintext!r}")
        print(f"[+] decoded flag: {plaintext_hex_to_flag(plaintext)}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"[-] {exc}", file=sys.stderr)
        raise SystemExit(1)
