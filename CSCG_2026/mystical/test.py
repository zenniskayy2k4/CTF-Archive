# def b91_decode(data):
#     # Alphabet chính xác lấy từ file mystical.ps trong repo
#     alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&()*+,-./:;<=>?@[]^_`{|}~\""
#     v = -1; b = 0; n = 0; out = bytearray()
#     for char in data:
#         c = alphabet.find(char)
#         if c == -1: continue
#         if v < 0: v = c
#         else:
#             v += c * 91
#             b |= v << n
#             n += 13 if (v & 8191) > 88 else 14
#             while n >= 8:
#                 out.append(b & 255); b >>= 8; n -= 8
#             v = -1
#     return out

# def rc4(key, data):
#     S = list(range(256)); j = 0
#     for i in range(256):
#         j = (j + S[i] + ord(key[i % len(key)])) % 256
#         S[i], S[j] = S[j], S[i]
#     i = j = 0; res = bytearray()
#     for char in data:
#         i = (i + 1) % 256; j = (j + S[i]) % 256
#         S[i], S[j] = S[j], S[i]
#         res.append(char ^ S[(S[i] + S[j]) % 256])
#     return res

# # Ghép đúng thứ tự 8 chuỗi từ ảnh
# ciphertext_b91 = (
#     "<eQsQ." + 
#     "b/HL#8%4Puo?w" + 
#     "p1XYYOizQb'Ho" +
#     "qruj>B4BP7QuV" + 
#     "dH6_U'Rmi=x$" + 
#     "nq6H-2*Tf7tOq" + 
#     "X@6IG4n$mF#=v" + 
#     "nq6H-2TF7tOg"
#     "5yYac3SPvEt/y" + 
#     "N0a,g8C-/aGa3"
# )

# # Giải mã Base91 rồi mới giải mã RC4 với key là '6666613'
# raw_bytes = b91_decode(ciphertext_b91)
# flag = rc4("6666613", raw_bytes)

# print(flag.decode('utf-8', errors='ignore'))


def b91_decode(data):
    # Alphabet Base91 tiêu chuẩn (thường dùng trong các bài CTF PostScript)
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

# Ghép chuỗi theo đúng thứ tự CCW (ngược chiều kim đồng hồ) từ 3 giờ
ciphertext_b91 = (
    "N0a,g8C-/aGa3" + 
    "5yYac3SPvEt/y" +
    "nq6H-2TF7tOg" +
    "X@6IG4n$mF#=v" +
    "nq6H-2*Tf7tOq" + 
    "dH6_U'Rmi=x$" + 
    "qruj>B4BP7QuV" +
    "p1XYYOizQb'Ho" +
    "b/HL#8%4Puo?w" + 
    "<eQsQ."
)

# ciphertext_b91 = (
#     "N0a,g8C-/aGa3" +
#     "5yYac3SP&Et/Y" + 
#     "nq6H-2TF7tOg" +
#     "X@6IG4n$mF#=&" + 
#     "dH6_U'Rmi=x$'" + 
#     "qrvj>B4BP7QuV" + 
#     "p1XYYQizQb'Ho" +
#     "b/HL#8%4Puo?w" + 
#     "<eQsQ." + 
# )

# Thực hiện giải mã
raw_bytes = b91_decode(ciphertext_b91)
flag = rc4("6666613", raw_bytes)

print("Flag của bạn là:", flag.decode('ascii', errors='ignore'))