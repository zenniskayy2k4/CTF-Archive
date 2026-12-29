with open("msg.enc", "r") as f:
    encrypted_data = f.read()
plaintext = ""
index = 1

for char in encrypted_data:
    if char.isalpha():
        base = ord('A') if char.isupper() else ord('a')
        decrypted_char = chr((ord(char) - base - index) % 26 + base)
        plaintext += decrypted_char
    else:
        plaintext += char
    index += 1
        
print(plaintext)