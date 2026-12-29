from SECRET import p, f, lb, pk, sk, sqi, FLAG
from Crypto.Hash import SHA256
from Crypto.Cipher import AES
from Crypto.Util.number import long_to_bytes
from Crypto.Util.Padding import pad

print(f"p: {p}")
print(f"f: {f}")
print(f"lb: {lb}\n")


print(f"Private key: {sk}\n")
print(f"Public key: {pk}\n")

sigma = sqi("Surrender the treasure now!", sk)
chal, resp = sigma
ker_poly = resp.kernel_polynomial()
hash_dat = long_to_bytes(int(ker_poly.discriminant().norm()))
sha = SHA256.new(hash_dat)

aes = AES.new(sha.digest(), AES.MODE_ECB)
ciphertext = aes.encrypt(pad(FLAG.encode(), 16))
print(f"flag: {ciphertext.hex()}")
