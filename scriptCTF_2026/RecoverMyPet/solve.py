import re
import zipfile
from pathlib import Path

import numpy as np
from PIL import Image

ZIP_PATH = "images.zip"
OUT_DIR = Path("images_out")
OUT_DIR.mkdir(exist_ok=True)

with zipfile.ZipFile(ZIP_PATH) as z:
    z.extractall(OUT_DIR)

desc_re = re.compile(r"donut (\d+) times.*\((\d+)/(\d+)\)")

def matmul(A, B, mod=60):
    a, b, c, d = A
    e, f, g, h = B
    return (
        (a * e + b * g) % mod,
        (a * f + b * h) % mod,
        (c * e + d * g) % mod,
        (c * f + d * h) % mod,
    )

def matpow(M, n, mod=60):
    R = (1, 0, 0, 1)
    while n:
        if n & 1:
            R = matmul(R, M, mod)
        M = matmul(M, M, mod)
        n >>= 1
    return R

def apply_map(img, M):
    arr = np.array(img.convert("RGB"))
    h, w = arr.shape[:2]
    out = np.empty_like(arr)

    a, b, c, d = M
    for y in range(h):
        for x in range(w):
            nx = (a * x + b * y) % w
            ny = (c * x + d * y) % h
            out[ny, nx] = arr[y, x]

    return Image.fromarray(out)

canvas = Image.new("RGB", (360, 360), "white")

for path in OUT_DIR.glob("*.png"):
    p, q = map(int, path.stem.split("_"))

    img = Image.open(path)
    desc = img.getexif()[270]
    m = desc_re.search(desc)

    n = int(m.group(1))
    row = int(m.group(2))
    col = int(m.group(3))

    # Generalized Arnold cat map:
    # M = [[1, p],
    #      [q, p*q + 1]]
    # det(M) = 1, so inverse is:
    inv = ((p * q + 1) % 60, (-p) % 60, (-q) % 60, 1)

    undo = matpow(inv, n, 60)
    tile = apply_map(img, undo)

    canvas.paste(tile, ((col - 1) * 60, (row - 1) * 60))

canvas.save("recovered_pet.png")
print("saved recovered_pet.png")