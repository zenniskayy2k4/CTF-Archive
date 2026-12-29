import pefile
from PIL import Image

with open("rev_artistic_warmup.exe", "rb") as f:
    data = f.read()

pe = pefile.PE("rev_artistic_warmup.exe")
rva = 0xC5020
offset = pe.get_offset_from_rva(rva)
expected = data[offset : offset + 90000]

# Giải mã XOR
pixels = bytes(b ^ 0xAA for b in expected)

# Windows DIB = BGRA, không phải RGBA
# Alpha channel = 0 → ảnh trong suốt → dùng RGBX để bỏ alpha
img = Image.frombytes("RGBX", (450, 50), pixels)

# Hoặc ép alpha = 255 để thấy được
img = img.convert("RGB")
img.save("flag.png")