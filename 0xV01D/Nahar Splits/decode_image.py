from PIL import Image
img = Image.open("config.xxhdpi/res/drawable-nodpi/oracle_icon.png")
pixels = img.tobytes()
print("".join(chr(p) for p in pixels if 32 <= p <= 126)[:50])