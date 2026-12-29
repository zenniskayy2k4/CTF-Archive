from PIL import Image
import numpy as np

enc = np.array(Image.open("enc.png").convert("RGB"))
org = np.array(Image.open("original.jpg").convert("RGB"))

# bit = 1 nếu Blue channel của pixel đã bị sửa
diff = enc[:, 0, 2] != org[:, 0, 2]

# Bit 1 cuối cùng nằm ở y=375
n = np.where(diff)[0].max() + 1
assert n % 8 == 0

bits = diff[:n].astype(int)

data = bytes(
    sum(bits[i + j] << (7 - j) for j in range(8))
    for i in range(0, n, 8)
)

print(data.decode())