def xor_decrypt(data, key):
    return bytes([b ^ key[i % len(key)] for i, b in enumerate(data)])

KEY = b"R3c4llM3"

encrypted_file = "flag.txt.enc" 

with open(encrypted_file, "rb") as f:
    encrypted_data = f.read()

decrypted_data = xor_decrypt(encrypted_data, KEY)

print(decrypted_data.decode('utf-8', errors='ignore'))