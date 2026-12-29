rom = open("v1t.bas.bin", "rb").read()
base = 0xF000

start = 0xF562 - base
end   = 0xF92F - base

W, H = 32, 12
grid = [["." for _ in range(W)] for _ in range(H)]

i = start
while i < end - 8:
    # Pattern:
    # A2 xx     LDX #mode
    # A0 yy     LDY #row
    # A9 aa     LDA #col
    # 20 78 F2  JSR $F278
    if (
        rom[i] == 0xA2 and
        rom[i + 2] == 0xA0 and
        rom[i + 4] == 0xA9 and
        rom[i + 6:i + 9] == bytes([0x20, 0x78, 0xF2])
    ):
        mode = rom[i + 1]
        row = rom[i + 3]
        col = rom[i + 5]

        if mode == 0 and 0 <= col < W and 0 <= row < H:
            grid[row][col] = "#"

        i += 9
    else:
        i += 1

for row in grid:
    print("".join(row))