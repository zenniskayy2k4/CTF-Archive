from Crypto.Util.number import inverse

m = 4294967296
outputs = [4176616824, 2681459949, 1541137174, 3272915523]
ciphertext_hex = "3cff226828ec3f743bb820352aff1b7021b81b623cff31767ad428672ef6"

# 1. Tìm hệ số a
# (x3 - x2) = a * (x2 - x1) mod m
diff1 = (outputs[1] - outputs[0]) % m
diff2 = (outputs[2] - outputs[1]) % m
# Tính nghịch đảo modulo của diff1 theo m
a = (diff2 * inverse(diff1, m)) % m

# 2. Tìm hệ số c
# x2 = (a * x1 + c) mod m => c = (x2 - a * x1) mod m
c = (outputs[1] - a * outputs[0]) % m

# 3. Tính output_5 (x5)
output_5 = (a * outputs[3] + c) % m
print(f"[*] Found output_5: {output_5}")

# 4. Giải mã XOR với ciphertext
# output_5 là số 4-byte (32-bit), cần chuyển thành bytes để XOR
key = output_5.to_bytes(4, byteorder='big')
ciphertext = bytes.fromhex(ciphertext_hex)

flag = ""
for i in range(len(ciphertext)):
    flag += chr(ciphertext[i] ^ key[i % 4])

print(f"[+] Flag: {flag}")