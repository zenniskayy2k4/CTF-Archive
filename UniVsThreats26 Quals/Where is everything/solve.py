from PIL import Image

img = Image.open("empty.png")
pixels = list(img.getdata())
binary_data = ""

# Lấy bit LSB của kênh Blue tại mỗi pixel thứ 3
for i in range(0, len(pixels), 3):
    blue_value = pixels[i][2] # (R, G, B)
    binary_data += str(blue_value & 1)

# Chuyển đổi chuỗi bit sang ký tự ASCII
def bits_to_str(bits):
    chars = []
    for i in range(0, len(bits), 8):
        byte = bits[i:i+8]
        if len(byte) == 8:
            chars.append(chr(int(byte, 2)))
    return "".join(chars)

whisper = bits_to_str(binary_data)
print(f"Whisper recovered: {whisper}")