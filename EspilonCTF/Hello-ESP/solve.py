# Dữ liệu bạn đã tìm thấy
encrypted_hex = "09 12 19 07 00 0E 07 35 3F 35 7D 3C 38 1E 3D 26 7F 1E 3E 7F 3E 72 34"
key_hex = "4C 41 49 4E"

cipher = [int(x, 16) for x in encrypted_hex.split()]
key = [int(x, 16) for x in key_hex.split()]

# Thực hiện XOR lặp lại key (Repeating Key XOR)
flag = ""
for i in range(len(cipher)):
    # i % len(key) giúp lặp lại key LAIN liên tục
    decrypted_char = cipher[i] ^ key[i % len(key)]
    flag += chr(decrypted_char)

print(flag)