import sys
from collections import defaultdict


def get_candidates(path):
    with open(path, "rb") as dump_file:
        data = dump_file.read()

    seen = set()
    candidates = []
    str_len = 0
    i = 0
    while i < len(data) - 1:
        if data[i] == 0xCF and data[i + 1] == 0x25:
            str_len += 1
            i += 1
        elif str_len > 0:
            if 0x20 <= data[i] <= 0x7E and data[i + 1] == 0x00:
                candidate = (str_len * b"\xCF\x25") + bytes([data[i], data[i + 1]])
                if candidate not in seen:
                    seen.add(candidate)
                    candidates.append(candidate.decode("utf-16-le"))
            str_len = 0
        i += 1
    return candidates


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"Usage: {sys.argv[0]} <keepass-process-dump>")

    by_pos = defaultdict(set)
    for candidate in get_candidates(sys.argv[1]):
        by_pos[len(candidate)].add(candidate[-1])

    for pos in sorted(by_pos):
        chars = "".join(sorted(by_pos[pos]))
        print(f"{pos:02d}: {chars}")


if __name__ == "__main__":
    main()
