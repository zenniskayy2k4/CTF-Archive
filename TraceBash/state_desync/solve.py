import binascii

def custom_sbox(val):
    return ((val ^ 0x5A) + 0x33) % 256

def decrypt(ciphertext, seed_a, seed_b):
    state_a = seed_a
    state_b = seed_b
    plaintext = bytearray()
    
    for byte in ciphertext:
        # Replicate the irregular clocking logic exactly
        clock_steps = (state_a & 0x0F) + 1 
        for _ in range(clock_steps):
            feedback = ((state_b >> 7) ^ (state_b >> 5) ^ (state_b >> 2) ^ (state_b >> 1)) & 1
            state_b = ((state_b << 1) | feedback) & 0xFF
            
        state_a = custom_sbox(state_a ^ state_b)
        keystream_byte = custom_sbox(state_b) ^ state_a
        
        # XORing the ciphertext with the keystream byte yields the plaintext
        plaintext.append(byte ^ keystream_byte)
        
    return plaintext

# Given ciphertext from the challenge 
ciphertext_hex = "1ad9756e666a336be1388c7d132c0a83aecfb9735366374196e187f78e38ece6"
ciphertext = binascii.unhexlify(ciphertext_hex)

print("[*] Brute-forcing 8-bit seeds...")

# Loop through all 65,536 possible seed pairs
found = False
for seed_a in range(256):
    for seed_b in range(256):
        decrypted = decrypt(ciphertext, seed_a, seed_b)
        
        # Check if the decrypted byte sequence looks like a flag prefix (e.g., 'flag' or 'CTF')
        # Here we check if it starts with common printable flag characters
        if decrypted.startswith(b"TBCTF{"):
            try:
                print(f"\n[+] Success! Found valid seeds: seed_a={seed_a}, seed_b={seed_b}")
                print(f"[+] Flag: {decrypted.decode('utf-8')}")
                found = True
                break
            except UnicodeDecodeError:
                continue
    if found:
        break
else:
    # If standard flag prefixes aren't caught, print out matches starting with standard ASCII letters
    print("\n[*] Initial flag format check missed. Running broader printable check...")
    for seed_a in range(256):
        for seed_b in range(256):
            decrypted = decrypt(ciphertext, seed_a, seed_b)
            # Check if the first 4 characters are typical printable text characters
            if all(32 <= b <= 126 for b in decrypted[:4]):
                print(f"Candidate (seed_a={seed_a}, seed_b={seed_b}): {decrypted[:30]}")