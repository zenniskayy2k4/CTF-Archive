from pathlib import Path

lines = Path("total_broadcast.txt").read_text().splitlines()

streams = [[0] * len(lines) for _ in range(9)]

for bit_pos, line in enumerate(lines):
    # 1-index positions for convenience
    y = [None] + [int(line[k - 1]) for k in range(1, 10)]

    b = [0] * 10

    for k in range(1, 10):
        b[k] = y[k] - sum(
            b[d]
            for d in range(1, k)
            if k % d == 0
        )

        assert b[k] in (0, 1)

    for d in range(1, 10):
        streams[d - 1][bit_pos] = b[d]


for freq, bits in enumerate(streams, 1):
    msg = bytes(
        int("".join(map(str, bits[i:i+8])), 2)
        for i in range(0, len(bits), 8)
    )

    print(freq, msg)