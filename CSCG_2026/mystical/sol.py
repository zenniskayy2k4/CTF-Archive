def b91_decode(data):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,-./:;<=>?@[]^_`{|}~\""
    v = -1; b = 0; n = 0; out = bytearray()
    for char in data:
        c = alphabet.find(char)
        if c == -1: continue
        if v < 0: v = c
        else:
            v += c * 91
            b |= v << n
            n += 13 if (v & 8191) > 88 else 14
            while n >= 8:
                out.append(b & 255); b >>= 8; n -= 8
            v = -1
    return out

def rc4(key, data):
    S = list(range(256)); j = 0
    for i in range(256):
        j = (j + S[i] + ord(key[i % len(key)])) % 256
        S[i], S[j] = S[j], S[i]
    i = j = 0; res = bytearray()
    for char in data:
        i = (i + 1) % 256; j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        res.append(char ^ S[(S[i] + S[j]) % 256])
    return res

# Dữ liệu chính xác 100% từ bạn
ciphertext_b91 = (
    "N0a,g8C-/aGa3" +
    "5yYac3SP&Et/Y" + 
    "nq6H-2TF7tOg" +
    "X@6IG4n$mF#=&" + 
    "dH6_U'Rmi=x$'" + 
    "qrvj>B4BP7QuV" + 
    "p1XYYQizQb'Ho" +
    "b/HL#8%4Puo?w" + 
    "<eQsQ."
)

key = "6666613"
raw_bytes = b91_decode(ciphertext_b91)
flag = rc4(key, raw_bytes)

print("KẾT QUẢ GIẢI MÃ:")
print(flag.decode('utf-8', errors='ignore'))