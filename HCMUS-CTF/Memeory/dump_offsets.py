import re
import sys
from pathlib import Path


def clean(blob):
    text = blob.decode("utf-8", errors="replace")
    return re.sub(r"[^\x09\x0a\x0d\x20-\x7e]", ".", text)


def main():
    if len(sys.argv) < 3:
        raise SystemExit(f"Usage: {sys.argv[0]} <file> <offset> [radius]")

    path = Path(sys.argv[1])
    offset = int(sys.argv[2], 0)
    radius = int(sys.argv[3]) if len(sys.argv) > 3 else 512
    start = max(0, offset - radius)
    length = radius * 2

    with path.open("rb") as f:
        f.seek(start)
        blob = f.read(length)

    print(f"=== offset {offset:#x}, window {start:#x}-{start + len(blob):#x} ===")
    print(clean(blob))
    print(blob.hex(" ", 1))


if __name__ == "__main__":
    main()
