from PIL import Image

img = Image.open("corrupt4.png").convert("RGB")

nibbles = []

for y in range(img.height):
    for x in range(img.width):
        r, g, b = img.getpixel((x, y))

        if b < 16:
            nibbles.append(b)

flag = bytes(
    (nibbles[i] << 4) | nibbles[i + 1]
    for i in range(0, len(nibbles), 2)
).decode()

print(flag)