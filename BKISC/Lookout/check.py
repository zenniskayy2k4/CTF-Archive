from Crypto.Cipher import AES
import base64

# Decode khóa và bản mã từ Base64 sang byte nhị phân
key = base64.b64decode("o4WlfbKbx1xik1TgTQGeOQ==")
ciphertext = base64.b64decode("ZhtaQLO0EzOr6M45OgQRSoIefOelWuYoM0EKFl1ysJ8=")

# Thử giải mã bằng AES chế độ ECB
try:
    cipher_ecb = AES.new(key, AES.MODE_ECB)
    decrypted_ecb = cipher_ecb.decrypt(ciphertext)
    print("Flag (ECB):", decrypted_ecb.decode('utf-8', errors='ignore'))
except Exception as e:
    print("Lỗi ECB:", e)

# Thử giải mã bằng AES chế độ CBC với IV mặc định (16 byte 0)
try:
    cipher_cbc = AES.new(key, AES.MODE_CBC, b'\x00' * 16)
    decrypted_cbc = cipher_cbc.decrypt(ciphertext)
    print("Flag (CBC):", decrypted_cbc.decode('utf-8', errors='ignore'))
except Exception as e:
    print("Lỗi CBC:", e)