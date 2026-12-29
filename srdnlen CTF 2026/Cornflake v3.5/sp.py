from Crypto.Cipher import ARC4
import binascii

key = b"s3cr3t_k3y_v1"
ciphertext = binascii.unhexlify("46f5289437bc009c17817e997ae82bfbd065545d")
cipher = ARC4.new(key)
username = cipher.decrypt(ciphertext)
print(f"Username cần thiết để làm admin: {username.decode('utf-8')}")