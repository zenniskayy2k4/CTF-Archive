import sys


SIG = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5"


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"Usage: {sys.argv[0]} <raw>")

    overlap = len(SIG) - 1
    base = 0
    prev = b""
    offsets = []
    with open(sys.argv[1], "rb") as raw:
        while True:
            chunk = raw.read(1024 * 1024 * 64)
            if not chunk:
                break
            data = prev + chunk
            start_base = base - len(prev)
            pos = data.find(SIG)
            while pos != -1:
                offsets.append(start_base + pos)
                pos = data.find(SIG, pos + 1)
            base += len(chunk)
            prev = data[-overlap:]

    print(len(offsets))
    for offset in offsets:
        print(hex(offset))


if __name__ == "__main__":
    main()
