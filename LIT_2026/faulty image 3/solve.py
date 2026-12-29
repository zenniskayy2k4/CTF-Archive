from PIL import Image

img = Image.open("corrupt3.png").convert("RGB")

flag = ""

# Border khác màu dài 7 pixel gợi ý stride = 7
for x in range(7, 211, 7):
    r, g, b = img.getpixel((x, 0))

    # Ba phép kiểm tra đều phải trả về cùng một ASCII value
    assert r == g - 13
    assert r == b // 2

    flag += chr(r)

print(flag)