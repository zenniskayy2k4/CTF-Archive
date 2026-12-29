#!/usr/bin/env python3
import re
import sys
import tarfile
import tempfile
import subprocess
from pathlib import Path


def get_html(path: Path) -> str:
    if path.suffix == '.html':
        return path.read_text(errors='ignore')
    # The challenge archive is a .tar.zst. Use system tar because zstd is not in Python stdlib.
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        subprocess.check_call(['tar', '--zstd', '-xf', str(path), '-C', str(td)])
        hits = list(td.rglob('*.html'))
        if not hits:
            raise SystemExit('no html found in archive')
        return hits[0].read_text(errors='ignore')


def extract_mem(html: str) -> bytes:
    mem = {}
    pat = re.compile(r'@property --m(\d+) \{\s*syntax: "<integer>";\s*initial-value: ([-\d]+);', re.S)
    for m in pat.finditer(html):
        mem[int(m.group(1))] = int(m.group(2)) & 0xff
    if not mem:
        raise SystemExit('no CSS memory properties found')
    return bytes(mem.get(i, 0) for i in range(max(mem) + 1))


def cstr(mem: bytes, addr: int, n: int | None = None) -> str:
    if n is None:
        out = bytearray()
        while addr < len(mem) and mem[addr] != 0:
            out.append(mem[addr])
            addr += 1
        return out.decode('latin1')
    return mem[addr:addr+n].split(b'\x00')[0].decode('latin1')


def check(cs: bytes) -> bool:
    c0,c1,c2,c3,c4,c5,c6,c7 = cs
    return all([
        (c6 ^ c2) == 0x6f,
        (c3 & c7) == 0,
        (c3 | c7) == 0x7f,
        (c6 | c3) == 0x3f,
        (c1 & c5) == 0x40,
        (c2 ^ c5) == 0x11,
        (c2 ^ c1) == 0x08,
        (c1 & c4) == 0x10,
        (c2 & c1) == 0x51,
        (c6 ^ c0) == 0x04,
        (c7 | c4) == 0x76,
        (c2 | c7) == 0x5f,
        (c3 | c4) == 0x39,
        (c3 ^ c5) == 0x71,
        (c6 & c1) == 0x10,
        (c7 ^ c4) == 0x76,
        (c3 & c0) == 0x30,
        (c2 ^ c4) == 0x69,
        (c2 | c4) == 0x79,
        (c4 ^ c0) == 0x02,
        (c6 ^ c3) == 0x0f,
    ])


def solve_password() -> str:
    vals = range(32, 127)
    for c2 in vals:
      for c1 in vals:
        if (c2 ^ c1) != 0x08 or (c2 & c1) != 0x51:
            continue
        for c5 in vals:
          if (c1 & c5) != 0x40 or (c2 ^ c5) != 0x11:
            continue
          for c4 in vals:
            if (c1 & c4) != 0x10 or (c2 ^ c4) != 0x69 or (c2 | c4) != 0x79:
                continue
            for c7 in vals:
              if (c7 | c4) != 0x76 or (c7 ^ c4) != 0x76 or (c2 | c7) != 0x5f:
                continue
              for c3 in vals:
                if (c3 & c7) != 0 or (c3 | c7) != 0x7f or (c3 | c4) != 0x39 or (c3 ^ c5) != 0x71:
                    continue
                for c6 in vals:
                  if (c6 ^ c2) != 0x6f or (c6 | c3) != 0x3f or (c6 & c1) != 0x10 or (c6 ^ c3) != 0x0f:
                    continue
                  for c0 in vals:
                    cand = bytes([c0,c1,c2,c3,c4,c5,c6,c7])
                    if check(cand):
                        return cand.decode()
    raise SystemExit('no password found')


def main() -> None:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('compiled-source-sheets.tar.zst')
    html = get_html(path)
    mem = extract_mem(html)
    password = solve_password()

    # The successful path prints these fixed pieces with x86CSS writeChar8/writeChar4 calls,
    # then writes the password buffer, then a closing brace.
    flag = ''.join([
        cstr(mem, 0x30a, 8),
        cstr(mem, 0x313, 8),
        cstr(mem, 0x31c, 8),
        cstr(mem, 0x325, 8),
        cstr(mem, 0x2e5, 4),
        password,
        '}',
    ])
    print('password:', password)
    print('flag:', flag)


if __name__ == '__main__':
    main()
