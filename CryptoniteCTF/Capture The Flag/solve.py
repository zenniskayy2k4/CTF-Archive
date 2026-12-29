def modInverse(a, m):
    for x in range(1, m):
        if (((a % m) * (x % m)) % m == 1):
            return x
    return None

def decrypt_affine(ciphertext, a, b):
    plaintext = ""
    a_inv = modInverse(a, 26)
    
    for char in ciphertext:
        if char.isalpha():
            # Công thức giải mã: D(y) = a_inv * (y - b) mod 26
            base = ord('a') if char.islower() else ord('A')
            y = ord(char) - base
            x = (a_inv * (y - b)) % 26
            plaintext += chr(x + base)
        else:
            # Giữ nguyên số và ký tự đặc biệt (leetspeak)
            plaintext += char
    return plaintext

# Dữ liệu từ file PDF của bạn
cipher_content = "w3ii0_4qq1o3_h1uw3a"
a, b = 3, 1

decrypted_content = decrypt_affine(cipher_content, a, b)
print(f"[*] Decrypted: {decrypted_content}")
print(f"[!] Flag: tachyon{{{decrypted_content}}}")