from Crypto.Cipher import AES
import base64

# 1. Thực hiện phép tính giống hệt Java
score = 6942069
math_val = ((score * 10) + 1) ** 4
math_str = str(math_val) # Sẽ ra "23223933611718049282381062002881" (đúng 32 ký tự)

# 2. Tạo Key và IV (Chuyển chuỗi thành mảng byte hex)
# Do chuỗi chỉ chứa số 0-9 nên có thể dùng luôn hàm từ hex
key_bytes = bytes.fromhex(math_str)
iv_bytes = bytes.fromhex(math_str[::-1]) # [::-1] là để đảo ngược chuỗi

# 3. Chuỗi Base64 cần giải mã
b64_ciphertext = "6Ach6HiD0JmCc1L+RwxDRzhW3sC1kS6XydgSuWVFpxVXRU8EjfuMxIMoIzMwK/ii"
ciphertext = base64.b64decode(b64_ciphertext)

# 4. Giải mã bằng AES-CBC
cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
padded_plaintext = cipher.decrypt(ciphertext)

# 5. Loại bỏ Padding (PKCS5) và in ra màn hình
padding_length = padded_plaintext[-1]
flag = padded_plaintext[:-padding_length].decode('utf-8')

print("Flag:", flag)