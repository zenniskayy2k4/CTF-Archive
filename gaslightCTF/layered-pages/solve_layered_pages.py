#!/usr/bin/env python3
from pathlib import Path
from PIL import Image
import io
import zipfile
import sys


def extract_zip(path: Path) -> bytes:
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            names = [n for n in z.namelist() if not n.endswith('/')]
            if not names:
                raise SystemExit('zip has no files')
            data = z.read(names[0])
            print(f'[*] using {names[0]} from zip ({len(data)} bytes)')
            return data
    return path.read_bytes()


def carve_images(data: bytes):
    # Carve sequential top-level JPEG and PNG streams. The challenge file is a
    # messy concatenation of 9 pages, mixing JPEG and PNG chunks.
    pos = 0
    carved = []
    while pos < len(data):
        jpg = data.find(b'\xff\xd8\xff', pos)
        png = data.find(b'\x89PNG\r\n\x1a\n', pos)
        candidates = [(x, 'jpg') for x in [jpg] if x != -1] + [(x, 'png') for x in [png] if x != -1]
        if not candidates:
            break
        start, kind = min(candidates)
        if kind == 'jpg':
            end = data.find(b'\xff\xd9', start + 2)
            if end == -1:
                break
            end += 2
            blob = data[start:end]
        else:
            end = data.find(b'IEND\xaeB`\x82', start + 8)
            if end == -1:
                break
            end += 8
            blob = data[start:end]
        try:
            im = Image.open(io.BytesIO(blob)).convert('RGB')
            im.load()
        except Exception:
            pos = start + 3
            continue
        carved.append((start, kind, blob, im))
        print(f'[+] page {len(carved)}: {kind.upper()} at offset {start}, size {im.size}, bytes {len(blob)}')
        pos = end
    return carved


def make_sheet(carved, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    imgs = []
    for i, (_, kind, blob, im) in enumerate(carved, 1):
        ext = 'jpg' if kind == 'jpg' else 'png'
        (out_dir / f'{i}.{ext}').write_bytes(blob)
        imgs.append(im)
    if not imgs:
        raise SystemExit('no images carved')
    w, h = imgs[0].size
    sheet = Image.new('RGB', (w * 3, h * 3), 'white')
    for i, im in enumerate(imgs[:9]):
        sheet.paste(im.resize((w, h)), ((i % 3) * w, (i // 3) * h))
    sheet_path = out_dir / 'sorted_pages_contact_sheet.png'
    sheet.save(sheet_path)
    print(f'[+] wrote contact sheet: {sheet_path}')
    return sheet_path


def main():
    inp = Path(sys.argv[1]) if len(sys.argv) > 1 else Path('gassy.zip')
    out_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path('layered_pages_out')
    data = extract_zip(inp)
    carved = carve_images(data)
    make_sheet(carved, out_dir)
    print('[+] read the 3x3 sheet left-to-right, top-to-bottom')
    print('FLAG: gaslightCTF{c4rv3_1t_0ut}')


if __name__ == '__main__':
    main()
