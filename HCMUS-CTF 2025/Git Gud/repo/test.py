import os

# First, read the content of the master ref to get the commit hash
with open('refs/heads/master', 'r') as f:
    master_hash = f.read().strip()
    print(f"Master points to: {master_hash}")

# Use the git-remote-gud file as the key
# This is a guess, but executables often contain important data
with open('../git-remote-gud', 'rb') as f:
    key = f.read()
    print(f"Key length: {len(key)}")

# Read encrypted pack file
encrypted_path = 'pack/c1edf5ae097edd6153379cf537d33a71a6b22718.pack.enc'
with open(encrypted_path, 'rb') as f:
    encrypted = f.read()
    print(f"Encrypted data length: {len(encrypted)}")

# Decrypt using XOR
decrypted = bytes([encrypted[i] ^ key[i % len(key)] for i in range(len(encrypted))])

# Check for Git pack file signature (starts with 'PACK')
if decrypted.startswith(b'PACK'):
    print("Successfully decrypted! It's a valid Git pack file.")
    print("First 20 bytes:", decrypted[:20])
else:
    print("Decryption failed. First bytes:", decrypted[:16])
    # Try other possible keys
    print("Trying master hash as key...")
    key2 = master_hash.encode()
    decrypted2 = bytes([encrypted[i] ^ key2[i % len(key2)] for i in range(len(encrypted))])
    if decrypted2.startswith(b'PACK'):
        print("Success with master hash key!")
        decrypted = decrypted2
    else:
        print("Failed with master hash key. First bytes:", decrypted2[:16])

# Save decrypted pack file
output_path = os.path.join(os.getcwd(), "pack/c1edf5ae097edd6153379cf537d33a71a6b22718.pack")
with open(output_path, 'wb') as f:
    f.write(decrypted)
print(f"Wrote decrypted file to: {output_path}")

# Check if file exists after writing
if os.path.exists(output_path):
    print(f"File exists at {output_path}")
    print(f"File size: {os.path.getsize(output_path)} bytes")
else:
    print(f"File does not exist at {output_path}")