import struct

def rc4(key, data):
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0
    out = []
    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        out.append(byte ^ S[(S[i] + S[j]) % 256])
    return bytes(out)

key = bytes.fromhex("3b20bb28da9117928cebaee88f691856")
raw = open("payload.bin", "rb").read()
xored = bytes([b ^ 0xAB for b in raw])
dec = rc4(key, xored)
open("payload_decrypted.dll", "wb").write(dec)