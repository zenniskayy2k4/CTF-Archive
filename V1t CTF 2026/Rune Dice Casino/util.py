from hashlib import sha256


def bytes_to_long(data: bytes) -> int:
    return int.from_bytes(data, "big")


def long_to_bytes(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    return value.to_bytes((value.bit_length() + 7) // 8, "big")


def hash_int(*items: object) -> int:
    h = sha256()
    for item in items:
        h.update(str(item).encode())
        h.update(b"|")
    return int.from_bytes(h.digest(), "big")


def parse_ints(line: str, count: int) -> list[int]:
    parts = line.strip().split()
    if len(parts) != count:
        raise ValueError(f"expected {count} integers")
    return [int(part, 10) for part in parts]

