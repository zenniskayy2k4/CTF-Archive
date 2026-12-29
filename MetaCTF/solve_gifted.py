#!/usr/bin/env python3
"""Reconstruct and decode the QR code hidden in gifted.zip/gifted/gift.gif."""
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile
import sys

import cv2
import numpy as np
from PIL import Image


def solve(archive: Path):
    with ZipFile(archive) as zf:
        gif_bytes = zf.read('gifted/gift.gif')

    with Image.open(BytesIO(gif_bytes)) as gif:
        assert gif.n_frames == 25, f'Expected 25 frames, found {gif.n_frames}'
        frames = []
        for index in range(gif.n_frames):
            gif.seek(index)
            frame = np.asarray(gif.convert('L'))
            assert frame.shape == (82, 82)
            frames.append(frame.copy())

    # 5 x 5 overlapping GIF tiles.  The outermost tiles are partly
    # clipped: the full QR image is 322x322, and the origin is at (-40,-40).
    canvas = np.full((322, 322), 255, dtype=np.uint8)
    covered = np.zeros_like(canvas, dtype=bool)
    for index, frame in enumerate(frames):
        row, col = divmod(index, 5)
        x, y = col * 80 - 40, row * 80 - 40
        x0, y0 = max(x, 0), max(y, 0)
        x1, y1 = min(x + 82, 322), min(y + 82, 322)
        if x0 >= x1 or y0 >= y1:
            continue
        patch = frame[y0-y:y1-y, x0-x:x1-x]
        dst = canvas[y0:y1, x0:x1]
        seen = covered[y0:y1, x0:x1]
        if np.any(seen & (dst != patch)):
            raise ValueError(f'Overlapping QR tiles disagree at frame {index}')
        dst[:] = patch
        seen[:] = True

    assert covered.all(), 'Some QR pixels were not reconstructed'
    output = archive.with_name('gifted_reconstructed_qr.png')
    Image.fromarray(canvas).save(output)

    # Add a white quiet zone around the QR for reliable decoding.
    padded = cv2.copyMakeBorder(canvas, 20, 20, 20, 20,
                                cv2.BORDER_CONSTANT, value=255)
    flag, corners, _ = cv2.QRCodeDetector().detectAndDecode(padded)
    if not flag:
        raise RuntimeError('Reconstructed QR code could not be decoded')
    print('Flag:', flag)
    print('Reconstructed QR:', output)


if __name__ == '__main__':
    solve(Path(sys.argv[1] if len(sys.argv) > 1 else 'gifted.zip').resolve())
