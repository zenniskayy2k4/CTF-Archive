import math
from Crypto.PublicKey import RSA

# Ciphertext từ file ciphertext.txt
ciphertext = 74466269981012769726976808178625131984750343149161837980356432953621717250809548846383470337361218455138535081513276984157178881648879174066739686609881288793991078627447595593426629670432577389665791640423264744031730765390783538814132282438169810454487824559833833343271984861408046153093380694333326064839

# Nội dung public1.pem.txt
pem1 = """-----BEGIN PUBLIC KEY-----
MIGeMA0GCSqGSIb3DQEBAQUAA4GMADCBiAKBgH4ugWyw10WjevJ/7sjZBBWj0c/k
srAIFqEUhNCanzx8h2u7fDxiAGL1ShkmiUnooLi7wAYrI6tZHQJ9IF5xsKiOixdt
gE6TVttPB+NtuNGerPhIN5L8b5FZOcDeRRYMpBGLgZcjrxoQVsZBii1mPTjZlS38
hmNFd5DtjGk6Q6MRAgMBAAE=
-----END PUBLIC KEY-----"""

# Nội dung public2.pem.txt
pem2 = """-----BEGIN PUBLIC KEY-----
MIGeMA0GCSqGSIb3DQEBAQUAA4GMADCBiAKBgGH1DJ0vAIIOn2BIF4X95prH+jx+
2xiEe9wKq0ePTNydqISAoV6/wLI6thJcOzAk1hCceOIna91yFNqoDt0J6IXBez7Z
EjbkhUBogwt/la/gUfrKqWifFbDj4IxPOyIOMrfl/POGOKczt+1WQBxWxBs/cJ7Z
TGz3c2uFb3Ij/JGnAgMBAAE=
-----END PUBLIC KEY-----"""

# Khôi phục thông tin khóa RSA
key1 = RSA.import_key(pem1)
key2 = RSA.import_key(pem2)

n1, e1 = key1.n, key1.e
n2, e2 = key2.n, key2.e

# Tìm thừa số chung p
p = math.gcd(n1, n2)

if p > 1:
    print(f"[+] Tìm thấy thừa số chung p: {p}")
    
    # Tính q cho cả hai moduli
    q1 = n1 // p
    q2 = n2 // p
    
    # Thử giải mã với cả hai khóa (bản mã thường nhỏ hơn Modulus N tương ứng)
    for i, (n, q, e) in enumerate([(n1, q1, e1), (n2, q2, e2)], 1):
        if ciphertext < n:
            try:
                phi = (p - 1) * (q - 1)
                # Tính khóa giải mã d
                d = pow(e, -1, phi)
                # Thực hiện giải mã m = c^d mod n
                m = pow(ciphertext, d, n)
                
                # Chuyển đổi số nguyên m về dạng byte/chuỗi ký tự
                m_bytes = m.to_bytes((m.bit_length() + 7) // 8, byteorder='big')
                print(f"[+] Kết quả giải mã từ Khóa {i}:")
                print(m_bytes.decode('utf-8', errors='ignore'))
            except Exception as ex:
                print(f"[-] Thất bại khi giải mã bằng Khóa {i}: {ex}")
else:
    print("[-] Không tìm thấy ước chung lớn nhất lớn hơn 1.")