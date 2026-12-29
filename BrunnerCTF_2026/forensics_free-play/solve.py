from pathlib import Path

data = Path("SaveGame1").read_bytes()

chunk = data[0x9D20:0x9DC0]

bits = "".join(
    "1" if b == 0x03 else "0"
    for b in chunk
)

decoded = bytes(
    int(bits[i:i+8], 2)
    for i in range(0, len(bits), 8)
)

print(decoded)