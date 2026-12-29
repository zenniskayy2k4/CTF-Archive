from Crypto.Cipher import DES3
from Crypto.Util.Padding import unpad
import base64

# 1. Khôi phục 3 phần Key
key1 = base64.b64decode("TjFudDNuZG8=")
key2 = bytes([83, 51, 99, 117, 114, 49, 116, 121])
key3 = bytes.fromhex("4b33792132303236")
key = key1 + key2 + key3  # Kết quả: b'N1nt3ndoS3cur1tyK3y!2026'

# 2. Tính toán IV bằng phép XOR
ivx = bytes.fromhex("0a001f0273760054")
ivm = b"M4r10Br0"
iv = bytes([a ^ b for a, b in zip(ivx, ivm)]) # Kết quả: b'G4m3C4rd'

# 3. Chuỗi bản mã
ct = bytes.fromhex("072a8e75459a545679f3aa56a9fafb38871022de0c9bd5d7ef55e8dad7861662eb0fb630d9cdf9dd8c64a3a8ac28b86a")

# 4. Giải mã bằng 3DES CBC
cipher = DES3.new(key, DES3.MODE_CBC, iv)
padded_pt = cipher.decrypt(ct)
pt = unpad(padded_pt, 8) # Xóa phần padding PKCS5 (Block size của 3DES là 8)

print("Flag:", pt.decode('utf-8'))