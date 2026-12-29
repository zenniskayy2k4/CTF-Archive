import os, base64
from PIL import Image
from pyzbar.pyzbar import decode

# 10x10 grid of 74x74 tiles = 740x740 QR code
grid_size = 10
tile_size = 74
output_img = Image.new("RGB", (grid_size * tile_size, grid_size * tile_size))

# Decode and sort
dirs = []
for d in os.listdir("output"):
    decoded = base64.b64decode(d).decode()
    num = int(decoded)
    dirs.append((num, d))
dirs.sort()

for num, d in dirs:
    img = Image.open(f"output/{d}/data/img.png")
    idx = num - 1  # 0-indexed
    row = idx // grid_size
    col = idx % grid_size
    output_img.paste(img, (col * tile_size, row * tile_size))

output_img.save("qr.png")

img = Image.open("qr.png")
results = decode(img)
for r in results:
    print("Decoded:", r.data.decode())