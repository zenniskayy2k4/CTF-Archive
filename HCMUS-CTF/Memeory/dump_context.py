import re
import sys
from pathlib import Path


def clean(blob):
    text = blob.decode("utf-8", errors="replace")
    text = re.sub(r"[^\x09\x0a\x0d\x20-\x7e]", ".", text)
    return text


def main():
    if len(sys.argv) < 3:
        raise SystemExit(f"Usage: {sys.argv[0]} <file> <needle> [radius]")

    path = Path(sys.argv[1])
    needle = sys.argv[2].encode()
    radius = int(sys.argv[3]) if len(sys.argv) > 3 else 1000
    data = path.read_bytes()
    pos = data.find(needle)
    while pos != -1:
        start = max(0, pos - radius)
        end = min(len(data), pos + len(needle) + radius)
        print(f"=== offset {pos:#x} ===")
        print(clean(data[start:end]))
        pos = data.find(needle, pos + 1)


if __name__ == "__main__":
    main()
