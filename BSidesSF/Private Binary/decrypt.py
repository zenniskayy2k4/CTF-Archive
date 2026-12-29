def rc4(key, data):
    S = list(range(256))
    j = 0
    out = []

    # KSA
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]

    # PRGA
    i = j = 0
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        k = S[(S[i] + S[j]) % 256]
        out.append(byte ^ k)

    return bytes(out)

# Key tìm được từ Ghidra
key = b"BSIDES_SF_2026"

# Đọc file flag.enc
with open("flag.enc", "rb") as f:
    encrypted_data = f.read()

# Giải mã
decrypted_data = rc4(key, encrypted_data)

# Lưu kết quả ra file mới
with open("flag_decrypted.bin", "wb") as f:
    f.write(decrypted_data)

print("Đã giải mã xong! Kiểm tra file flag_decrypted.bin")