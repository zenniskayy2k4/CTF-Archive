import sys
from pathlib import Path


def main():
    data = Path(sys.argv[1]).read_bytes()
    needle = b'Protected="True"'
    pos = data.find(needle)
    count = 0
    while pos != -1:
        print(count, hex(pos), repr(data[pos - 60:pos + 160]))
        count += 1
        pos = data.find(needle, pos + 1)
    print("count", count)


if __name__ == "__main__":
    main()
