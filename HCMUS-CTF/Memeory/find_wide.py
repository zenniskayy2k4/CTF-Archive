import re
import sys
from pathlib import Path


def clean(blob):
    text = blob.decode("utf-16-le", errors="replace")
    return re.sub(r"[^\x09\x0a\x0d\x20-\x7e]", ".", text)


def main():
    if len(sys.argv) < 3:
        raise SystemExit(f"Usage: {sys.argv[0]} <file> <ascii-needle> [radius]")

    path = Path(sys.argv[1])
    needle = sys.argv[2].encode("utf-16-le")
    radius = int(sys.argv[3]) if len(sys.argv) > 3 else 300
    with path.open("rb") as f:
        data = f.read()

    pos = data.find(needle)
    count = 0
    while pos != -1:
        count += 1
        start = max(0, pos - radius * 2)
        end = min(len(data), pos + len(needle) + radius * 2)
        print(f"=== offset {pos:#x} ===")
        print(clean(data[start:end]))
        pos = data.find(needle, pos + 2)
    print(f"hits={count}")


if __name__ == "__main__":
    main()
