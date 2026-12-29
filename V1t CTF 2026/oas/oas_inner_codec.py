from pathlib import Path

import repair_oas as r


def inner_encode(src: bytes, qcc0: int) -> bytes:
    exp = [0] * 512
    log = [0] * 256
    exp[0] = 1
    v = 2
    for i in range(1, 255):
        exp[i] = v
        log[v] = i
        v <<= 1
        if v & 0x100:
            v ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]

    n = len(src)
    k = ((n // 17 - n + 16 * (n // 17) + 17) % 17 + n) // 17
    if k == 0:
        k = 1
    data = bytearray([0xFF] * (17 * k))
    data[:n] = src
    parity = bytearray(6 * k)

    for block in range(k):
        row = data[17 * block : 17 * block + 17]
        for col, step in enumerate(range(8, 14)):
            acc = 0
            power = 3
            for byte in row:
                coeff = exp[power % 255]
                if coeff and byte:
                    acc ^= exp[(log[byte] + log[coeff]) & 0xFF]
                power += step
            parity[6 * block + col] = acc

    v29 = qcc0 ^ n
    v30 = r.sm(v29 ^ 0x666F675F636F6C73)
    v31 = r.sm(v29 ^ 0x666F675F7461696C)
    cut = k * (v30 % 3 + 2) + (v31 % k)
    if 23 * k <= cut:
        cut = k
    out_len = 23 * k - cut

    out = bytearray()
    pos = 0
    for _ in range(23):
        col = pos % 23
        if col <= 16:
            for block in range(k):
                out.append(data[17 * block + col])
                if len(out) == out_len:
                    return bytes(out)
        else:
            pcol = col - 17
            for block in range(k):
                out.append(parity[6 * block + pcol])
                if len(out) == out_len:
                    return bytes(out)
        pos += 7
    return bytes(out)


if __name__ == "__main__":
    for p in ["test_oas/quiz"]:
        src = Path(p).read_bytes()
        print(p, len(src), inner_encode(src, 0x0867944C73FC1153).hex(), len(inner_encode(src, 0x0867944C73FC1153)))
