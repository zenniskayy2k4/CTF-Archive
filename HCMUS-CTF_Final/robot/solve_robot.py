import argparse
import base64
import getpass
import os
import socket
import string
import time
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageDraw, ImageFont


HOST = "robot.blackpinker.com"
PORT = 1337
GRID = 4
CELL = 256
TEMPLATE_SIZE = 128
FOREGROUND_WEIGHT = 4.0
CHARSET = string.ascii_uppercase + string.digits
FONT_CANDIDATES = (
    "LiberationSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    "/usr/share/fonts/liberation-sans/LiberationSans-Bold.ttf",
)


def recv_until(sock, marker, timeout=180.0, idle_timeout=15.0):
    sock.settimeout(0.5)
    marker = marker if isinstance(marker, bytes) else marker.encode()
    start = time.time()
    last_data_at = start
    data = bytearray()
    while time.time() - start < timeout:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            if idle_timeout is not None and data and time.time() - last_data_at > idle_timeout:
                break
            continue
        if not chunk:
            break
        last_data_at = time.time()
        data.extend(chunk)
        if marker in data:
            break
    return bytes(data)


def recv_round_text(sock, timeout):
    sock.settimeout(0.5)
    start = time.time()
    data = bytearray()
    while time.time() - start < timeout:
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            continue
        if not chunk:
            break
        data.extend(chunk)
        if b"\nAnswer:" in data:
            break
        if (b"Incorrect." in data or b"Timeout." in data) and len(data) < 4096:
            break
    return bytes(data).decode("utf-8", "ignore")


def get_token(args):
    if args.token:
        return args.token
    if args.token_file:
        return Path(args.token_file).read_text(encoding="utf-8").strip()
    if os.environ.get("TEAM_TOKEN"):
        return os.environ["TEAM_TOKEN"].strip()
    return getpass.getpass("Team token: ").strip()


def connect_menu(token, host, port):
    sock = socket.create_connection((host, port), timeout=10)
    recv_until(sock, b"Team token:", timeout=5)
    sock.sendall(token.encode() + b"\n")
    menu = recv_until(sock, b"Choice:", timeout=10)
    if b"OK." not in menu:
        raise RuntimeError("Token rejected or menu not reached")
    return sock


def extract_base85(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    candidates = [line for line in lines if len(line) > 1000 and " " not in line]
    if not candidates:
        raise ValueError("Could not find Base85 image in server output")
    return max(candidates, key=len)


def decode_image(text):
    raw = base64.b85decode(extract_base85(text).encode())
    arr = np.frombuffer(raw, np.uint8)
    image = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if image is None:
        raise ValueError("Decoded payload is not a complete image")
    return image


def find_font_path():
    for candidate in FONT_CANDIDATES:
        path = Path(candidate)
        if path.exists():
            return str(path)
    raise FileNotFoundError(
        "LiberationSans-Bold.ttf not found. Put it next to solve_robot.py "
        "or install fonts-liberation."
    )


def split_cells(image):
    if image.shape[:2] != (GRID * CELL, GRID * CELL):
        image = cv2.resize(image, (GRID * CELL, GRID * CELL), interpolation=cv2.INTER_AREA)
    for row in range(GRID):
        for col in range(GRID):
            y, x = row * CELL, col * CELL
            yield image[y : y + CELL, x : x + CELL]


def render_mask(char, font_path, size):
    canvas = Image.new("L", (CELL, CELL), 0)
    font = ImageFont.truetype(font_path, size)
    draw = ImageDraw.Draw(canvas)
    bbox = draw.textbbox((0, 0), char, font=font)
    width, height = bbox[2] - bbox[0], bbox[3] - bbox[1]
    x = (CELL - width) // 2 - bbox[0]
    y = (CELL - height) // 2 - bbox[1]
    draw.text((x, y), char, font=font, fill=255)
    small = cv2.resize(np.array(canvas), (TEMPLATE_SIZE, TEMPLATE_SIZE), interpolation=cv2.INTER_AREA)
    mask = small > 64
    return mask, ~mask


def build_templates(font_path):
    templates = []
    kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
    for char in CHARSET:
        for size in (130, 150, 160, 170, 190):
            mask, inverse = render_mask(char, font_path, size)
            boundary = cv2.morphologyEx(mask.astype(np.uint8) * 255, cv2.MORPH_GRADIENT, kernel) > 0
            templates.append((char, mask, inverse, boundary, ~boundary, float(mask.sum())))
    return templates


def prep_cell(cell):
    gray = cv2.cvtColor(cell, cv2.COLOR_BGR2GRAY)
    gray = cv2.resize(gray, (TEMPLATE_SIZE, TEMPLATE_SIZE), interpolation=cv2.INTER_AREA)
    gray = gray.astype(np.float32)
    background = cv2.GaussianBlur(gray, (0, 0), 12)
    residual = gray - background
    edges = cv2.Canny(gray.astype(np.uint8), 40, 120) > 0
    foreground = foreground_mask(residual)
    return residual, edges, foreground, float(foreground.sum()) + 1e-6


def foreground_mask(residual):
    absolute = np.abs(residual).astype(np.uint8)
    _, mask = cv2.threshold(absolute, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3)))
    count, labels, stats, _ = cv2.connectedComponentsWithStats(mask)
    clean = np.zeros_like(mask, dtype=bool)
    for component in range(1, count):
        if stats[component, cv2.CC_STAT_AREA] >= 60:
            clean[labels == component] = True
    return clean


def score_template(residual, edges, foreground, foreground_area, mask, inverse, boundary, not_boundary, mask_area):
    std = residual.std() + 1e-3
    score = abs(residual[mask].mean() - residual[inverse].mean()) / std
    score += 0.25 * (edges[boundary].mean() - edges[not_boundary].mean())
    overlap = float((foreground & mask).sum())
    coverage = overlap / (mask_area + 1e-6)
    precision = overlap / foreground_area
    score += FOREGROUND_WEIGHT * 0.5 * (coverage + precision)
    return float(score)


def solve_image(image, templates, return_details=False):
    answer = []
    details = []
    for cell in split_cells(image):
        residual, edges, foreground, foreground_area = prep_cell(cell)
        scores = sorted(
            (
                (
                    score_template(
                        residual,
                        edges,
                        foreground,
                        foreground_area,
                        mask,
                        inverse,
                        boundary,
                        not_boundary,
                        mask_area,
                    ),
                    char,
                )
                for char, mask, inverse, boundary, not_boundary, mask_area in templates
            ),
            reverse=True,
        )
        _, char = scores[0]
        answer.append(char)
        if return_details:
            best_by_char = {}
            for score, candidate in scores:
                best_by_char.setdefault(candidate, score)
            details.append(sorted(best_by_char.items(), key=lambda item: item[1], reverse=True)[:5])
    result = "".join(answer)
    if return_details:
        return result, details
    return result


def solve_local_image(path, templates):
    image = cv2.imread(str(path), cv2.IMREAD_COLOR)
    if image is None:
        raise ValueError(f"Could not read image: {path}")
    print(solve_image(image, templates))


def play(args, token, templates):
    if args.dump_dir:
        args.dump_dir.mkdir(parents=True, exist_ok=True)
    sock = connect_menu(token, args.host, args.port)
    try:
        sock.sendall(b"2\n")
        for round_idx in range(1, args.rounds + 1):
            text = recv_round_text(sock, timeout=args.recv_timeout)
            try:
                image = decode_image(text)
            except Exception:
                print("[server]", repr(text[-500:]), flush=True)
                raise
            if args.dump_dir:
                cv2.imwrite(str(args.dump_dir / f"round_{round_idx:03d}.png"), image)
            if args.verbose_scores:
                answer, details = solve_image(image, templates, return_details=True)
                for cell_idx, top in enumerate(details):
                    print(f"[score] r{round_idx:03d} c{cell_idx:02d} {top}", flush=True)
            else:
                answer = solve_image(image, templates)
            print(f"[play] {round_idx:03d}/{args.rounds:03d} {answer}", flush=True)
            sock.sendall(answer.encode() + b"\n")
            time.sleep(0.03)
        if args.rounds >= 100:
            print(recv_until(sock, b"}", timeout=8).decode("utf-8", "ignore"))
    finally:
        sock.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--token")
    parser.add_argument("--token-file")
    parser.add_argument("--rounds", type=int, default=100)
    parser.add_argument("--recv-timeout", type=float, default=180.0)
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=15.0,
        help="Only used for short non-image reads; round image reads wait for the Answer prompt.",
    )
    parser.add_argument("--image", type=Path, help="Solve a local 1024x1024 round image instead of connecting.")
    parser.add_argument("--dump-dir", type=Path)
    parser.add_argument("--verbose-scores", action="store_true")
    args = parser.parse_args()

    templates = build_templates(find_font_path())
    if args.image:
        solve_local_image(args.image, templates)
        return
    play(args, get_token(args), templates)


if __name__ == "__main__":
    main()
