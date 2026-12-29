from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from hashlib import sha256

# Challenge Data
p = 13407807929942597099574024998205846127479365820592393377723561443721764030073546976801874298166903427690031
iv = bytes.fromhex("fa919bb993a1befde685c90421595e27")
ciphertext = bytes.fromhex("534c708e7dd75a1b7ada5cb512d16bb2e8b6bf0df62b6f5e5df0e7e444fa46166426cb5a77d85b53032c3f959aeba907")

# The two possible shared secrets
possible_shared = [1, p - 1]

for shared in possible_shared:
    # Recreate the AES key exactly how the server did
    key = sha256(str(shared).encode()).digest()[:16]
    
    try:
        cipher = AES.new(key, AES.MODE_CBC, iv)
        decrypted = cipher.decrypt(ciphertext)
        flag = unpad(decrypted, 16)
        print(f"{flag.decode()}")
        break
    except (ValueError, KeyError):
        # Padding error or decryption failure, try the other option
        continue