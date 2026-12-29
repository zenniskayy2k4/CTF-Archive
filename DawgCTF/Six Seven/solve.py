def gen(start):
    return (((6 * 7) * (start - 6) * 7) + ((start * 6) - 7) * (start ^ 6)) % 255

ct_hex = "9f2eadbd998e9ca1aab6bfbba9bf85afa9bf85a9bfb9a8bfaea985b3b485a3b5afa885a9aea8bfbbb785b9b3aab2bfa8a985ece3b8bcbfebe3eebbbceee9bceab9bea7"
ct = bytes.fromhex(ct_hex)

# Bước 1: Tìm key[0] dựa vào byte đầu của flag 'D'
key0 = ct[0] ^ ord('D')

# Bước 2: Tạo lại toàn bộ key
key = [key0]
for i in range(1, len(ct)):
    key.append(gen(key[i-1]))

# Bước 3: Giải mã bằng cách XOR ct với key
flag = "".join(chr(k ^ c) for k, c in zip(key, ct))
print("Flag:", flag)