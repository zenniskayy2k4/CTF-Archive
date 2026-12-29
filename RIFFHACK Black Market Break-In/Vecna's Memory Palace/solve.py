import base64
from itertools import cycle

# 6 chuỗi Base64 lấy trực tiếp từ file snapshot
b64_frags = [
    "UklEPTB8UE9TPTF8U0laRT01M3xCTE9CPWIyMTE3MmQzODJhMmQyYjIxNjYyNTNiMjc2YjYyNzEyYjIwM2EzYjI4MjczNDI2NjM2ZDY5",
    "UklEPTF8UE9TPTN8U0laRT01M3xCTE9CPTY2OTczNmM2NDJlNzgzNDc5MmIyZjY3MmQ3OTZmMmQ3MTdjNjQyYzc3NjY3ZDc5N2E2Njdk",
    "UklEPTJ8UE9TPTV8U0laRT01M3xCTE9CPWMzYzJlM2MyZTI3NmM2OTZhMTIxNDA0MDYxZTAwNjUwMDFmMDQxMDYzNjI3MTc5NjI2OTM0",
    "UklEPTN8UE9TPTB8U0laRT01M3xCTE9CPTMzNjMzNjM5M2QyNzM1MjkyMjIzMTQyNzJmM2UyZDYzNmQ2OTI0MjczZDJjMjczYjJhMzAy",
    "UklEPTR8UE9TPTR8U0laRT01M3xCTE9CPTcxNjA3ZDc5N2I2YjdkNzIzMjJmN2U3ZDMxNzA3MTZlMmE2YjYyNzEzZDJmM2IyNDJhMjUw",
    "UklEPTV8UE9TPTJ8U0laRT01M3xCTE9CPTNhM2EzMjNhMjIzODNlM2IzYTBjMjYyODMwMjMzZDNkM2IyMTI3MjM2OTY1NmMyMDIwMjA2"
]

fragments = {}

# 1. Base64 Decode và lấy BLOB theo POS
for b64 in b64_frags:
    decoded = base64.b64decode(b64).decode('utf-8')
    parts = decoded.split('|')
    pos = int(parts[1].split('=')[1])
    blob = parts[3].split('=')[1]
    fragments[pos] = blob

# 2. Sắp xếp lại chuỗi Hex theo POS
full_hex = "".join([fragments[i] for i in range(6)])

# 3. Chuyển Hex sang mảng Bytes
encrypted_bytes = bytes.fromhex(full_hex)

# 4. XOR với khóa HAWKINS
key = b"HAWKINS"
decrypted_bytes = bytearray()
for i, byte in enumerate(encrypted_bytes):
    decrypted_bytes.append(byte ^ key[i % len(key)])

# In kết quả
print(decrypted_bytes.decode('utf-8'))