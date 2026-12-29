#!/usr/bin/env python3
import re
import sys
import imageio.v2 as imageio
import numpy as np
from tqdm import tqdm

FLAG_RE = re.compile(rb"HCMUS-CTF\{[a-z0-9_]{46}\}")

def decode(video_path, out_path, block=4, threshold=128):
    reader = imageio.get_reader(video_path, "ffmpeg")
    meta = reader.get_meta_data()

    fps = meta.get("fps")
    duration = meta.get("duration")
    total = None
    if fps and duration:
        total = int(fps * duration)

    leftover = np.array([], dtype=np.uint8)

    with open(out_path, "wb") as f:
        for frame in tqdm(reader, total=total, desc=f"decode block={block}"):
            gray = frame[:, :, :3].mean(axis=2)

            h, w = gray.shape
            h = h // block * block
            w = w // block * block
            gray = gray[:h, :w]

            # chia frame thành các block block x block rồi lấy mean
            blocks = gray.reshape(h // block, block, w // block, block).mean(axis=(1, 3))

            # đen = 1, trắng = 0, giống code gốc
            bits = (blocks < threshold).astype(np.uint8).reshape(-1)

            if leftover.size:
                bits = np.concatenate([leftover, bits])

            usable = bits.size // 8 * 8
            if usable:
                f.write(np.packbits(bits[:usable], bitorder="big").tobytes())

            leftover = bits[usable:]

def scan(path):
    data = open(path, "rb").read()
    trimmed = data.rstrip(b"\x00")

    open(path + ".trim", "wb").write(trimmed)

    print(f"\n[*] {path}")
    print("[*] size:", len(data), "trim:", len(trimmed))
    print("[*] head:", data[:32])

    m = FLAG_RE.search(data)
    if m:
        print("[+] FLAG:", m.group().decode())
        return True

    m = FLAG_RE.search(trimmed)
    if m:
        print("[+] FLAG:", m.group().decode())
        return True

    print("[-] flag not found directly")
    return False

if len(sys.argv) != 2:
    print(f"Usage: {sys.argv[0]} badapple3.mkv")
    sys.exit(1)

video = sys.argv[1]

# code gốc hardcode pixel_size=4, nhưng README nói có thể dùng block lớn/2x2,
# nên thử vài block size.
for block in [4, 2, 8, 1]:
    out = f"decoded_block{block}.bin"
    decode(video, out, block=block)
    if scan(out):
        break