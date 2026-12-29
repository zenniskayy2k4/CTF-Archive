import base64

def xor_decrypt(data, key):
    return bytes([data[i] ^ key[i % len(key)] for i in range(len(data))])

target_b32 = "TZVHUUNOJIHU77SKB5F7WSALD74R6BIY7NEF6HHYDQGR36A3AVGPQFS4DGYA===="
ciphertext = base64.b32decode(target_b32)

# Thử khóa tìm được từ SDG{
key = bytes([0xcd, 0x2e, 0x3d, 0x2a])
print(xor_decrypt(ciphertext, key).decode())