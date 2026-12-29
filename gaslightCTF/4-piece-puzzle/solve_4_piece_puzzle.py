#!/usr/bin/env python3
from pathlib import Path
from zipfile import ZipFile
from PIL import Image
import numpy as np
import re
import tempfile
import sys

# Extract the 0x10 bit-plane from RGB bytes, row-major, packed MSB-first.
def extract_text(path: Path, rotation: int = 0) -> str:
    im = Image.open(path).convert("RGB")
    if rotation:
        im = im.rotate(rotation, expand=True)
    arr = np.array(im)
    flat = arr.reshape(-1, 3)              # row-major pixels, RGB order
    bits = ((flat >> 4) & 1).reshape(-1)   # bit 4, zero-indexed
    bits = bits[: len(bits) // 8 * 8].astype(np.uint8)
    data = np.packbits(bits, bitorder="big").tobytes()

    # The hidden strings are at the start after the correct rotation, followed by 0xff padding.
    data = data.split(b"\xff", 1)[0]
    return data.decode("ascii", errors="ignore")


def main() -> None:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} puzzle_pieces.zip")
        raise SystemExit(1)

    zpath = Path(sys.argv[1])
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        with ZipFile(zpath) as z:
            z.extractall(td)

        base = td / "puzzle_pieces"
        # First extraction says "rotate me!". These rotations reveal the pieces.
        rotations = {
            "piece1.png": 0,
            "piece2.png": 180,
            "piece3.png": 270,
            "piece4.png": 270,
        }

        chunks = []
        for name, rot in rotations.items():
            text = extract_text(base / name, rot)
            print(f"{name} rot={rot}: {text!r}")
            text = text.replace("rotate me!", "").strip()
            chunks.append(text)

        flag = "".join(chunks)
        m = re.search(r"gaslightCTF\{[^}]+\}", flag)
        if m:
            print("FLAG:", m.group(0))
        else:
            print("combined:", flag)

if __name__ == "__main__":
    main()
