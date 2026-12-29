#!/usr/bin/env python3
import gzip
import io
import math
import struct
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

# Minimal dependency-free NBT parser, enough for Minecraft 1.20 region chunks.
def _read(f, n):
    b = f.read(n)
    if len(b) != n:
        raise EOFError
    return b

def _u8(f): return _read(f, 1)[0]
def _i8(f): return struct.unpack('>b', _read(f, 1))[0]
def _u16(f): return struct.unpack('>H', _read(f, 2))[0]
def _i16(f): return struct.unpack('>h', _read(f, 2))[0]
def _i32(f): return struct.unpack('>i', _read(f, 4))[0]
def _i64(f): return struct.unpack('>q', _read(f, 8))[0]
def _f32(f): return struct.unpack('>f', _read(f, 4))[0]
def _f64(f): return struct.unpack('>d', _read(f, 8))[0]

def _str(f):
    n = _u16(f)
    return _read(f, n).decode('utf-8', 'replace')

def _payload(f, tag):
    if tag == 0: return None
    if tag == 1: return _i8(f)
    if tag == 2: return _i16(f)
    if tag == 3: return _i32(f)
    if tag == 4: return _i64(f)
    if tag == 5: return _f32(f)
    if tag == 6: return _f64(f)
    if tag == 7:
        return _read(f, _i32(f))
    if tag == 8:
        return _str(f)
    if tag == 9:
        elem = _u8(f)
        return [_payload(f, elem) for _ in range(_i32(f))]
    if tag == 10:
        out = {}
        while True:
            elem = _u8(f)
            if elem == 0:
                return out
            name = _str(f)
            out[name] = _payload(f, elem)
    if tag == 11:
        n = _i32(f)
        return list(struct.unpack('>' + 'i' * n, _read(f, 4 * n))) if n else []
    if tag == 12:
        n = _i32(f)
        return list(struct.unpack('>' + 'q' * n, _read(f, 8 * n))) if n else []
    raise ValueError(f'unknown NBT tag {tag}')

def parse_nbt(raw):
    f = io.BytesIO(raw)
    root_tag = _u8(f)
    if root_tag == 0:
        return {}
    _ = _str(f)  # root name
    return _payload(f, root_tag)

def iter_chunks(region_path):
    data = region_path.read_bytes()
    if len(data) < 8192:
        return
    stem = region_path.stem.split('.')
    rx, rz = int(stem[1]), int(stem[2])

    for idx in range(1024):
        ent = data[idx * 4:(idx + 1) * 4]
        sector = int.from_bytes(ent[:3], 'big')
        count = ent[3]
        if not sector or not count:
            continue

        p = sector * 4096
        length = int.from_bytes(data[p:p + 4], 'big')
        ctype = data[p + 4]
        payload = data[p + 5:p + 4 + length]

        if ctype == 1:
            raw = gzip.decompress(payload)
        elif ctype == 2:
            raw = zlib.decompress(payload)
        elif ctype == 3:
            raw = payload
        else:
            continue

        lx, lz = idx % 32, idx // 32
        yield rx * 32 + lx, rz * 32 + lz, parse_nbt(raw)

def decode_section(sec, cx, cz):
    bs = sec.get('block_states')
    if not isinstance(bs, dict):
        return
    palette = bs.get('palette', [])
    if not palette:
        return

    n = len(palette)
    if n == 1:
        indices = [0] * 4096
    else:
        bits = max(4, (n - 1).bit_length())
        per_long = 64 // bits
        mask = (1 << bits) - 1
        indices = []
        for raw in bs.get('data', []):
            u = raw & ((1 << 64) - 1)
            for j in range(per_long):
                indices.append((u >> (j * bits)) & mask)
        indices = indices[:4096]

    sy = sec['Y']
    for i, pi in enumerate(indices):
        if pi >= n:
            continue
        block = palette[pi]
        name = block.get('Name', '')
        x = cx * 16 + (i & 15)
        z = cz * 16 + ((i >> 4) & 15)
        y = sy * 16 + ((i >> 8) & 15)
        yield (x, y, z), name

def locate_world(root):
    candidates = list(root.rglob('level.dat'))
    if not candidates:
        raise SystemExit('Could not find level.dat in archive')
    return candidates[0].parent

def solve(zip_path):
    with tempfile.TemporaryDirectory() as td:
        with zipfile.ZipFile(zip_path) as zf:
            zf.extractall(td)
        world = locate_world(Path(td))

        wanted = {}
        for region in (world / 'region').glob('r.*.*.mca'):
            for cx, cz, chunk in iter_chunks(region):
                for sec in chunk.get('sections', []):
                    # The checker is entirely in section Y=-4 (world y -64..-49).
                    if sec.get('Y') != -4:
                        continue
                    pal = sec.get('block_states', {}).get('palette', [])
                    names = {p.get('Name', '') for p in pal if isinstance(p, dict)}
                    if not ({'minecraft:redstone_wire', 'minecraft:redstone_wall_torch'} & names):
                        continue
                    for pos, name in decode_section(sec, cx, cz):
                        x, y, z = pos
                        if y == -62 and z == -6 and x % 2 != 0:
                            if name in ('minecraft:redstone_wire', 'minecraft:redstone_wall_torch'):
                                wanted[x] = name

        # 64 checker bits: read from the spawn-side end, x=7 down to x=-119.
        xs = list(range(7, -120, -2))
        if any(x not in wanted for x in xs):
            missing = [x for x in xs if x not in wanted]
            raise SystemExit(f'Missing checker positions: {missing}')

        # Structural encoding:
        #   wire       -> expected bit 1
        #   wall torch -> expected bit 0
        bits = ''.join('1' if wanted[x] == 'minecraft:redstone_wire' else '0' for x in xs)
        chars = ''.join(chr(int(bits[i:i+8], 2)) for i in range(0, 64, 8))

        print('bits :', ' '.join(bits[i:i+8] for i in range(0, 64, 8)))
        print('text :', chars)
        print('flag :', f'scriptCTF{{{chars}}}')

if __name__ == '__main__':
    if len(sys.argv) != 2:
        raise SystemExit(f'usage: {sys.argv[0]} mc-checker.zip')
    solve(Path(sys.argv[1]))
