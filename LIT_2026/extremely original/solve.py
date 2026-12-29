import string

alphabet = string.ascii_uppercase + string.ascii_lowercase + string.digits + "+/"
ciphertext = "oyO+UrMXccyqeo2W+WA5jZPVXNSAyYVwGt"

state = 35
plaintext = []

for char in ciphertext:
    key = state
    value = alphabet.index(char) ^ key
    plaintext.append(alphabet[value])
    state = (21 * state + 27) % 64

plaintext = "".join(plaintext)

assert plaintext == "LITCTFtH3+XOR+fuNct10n+1s/n0t+s4F3"
print(f"LITCTF{{{plaintext[6:]}}}")