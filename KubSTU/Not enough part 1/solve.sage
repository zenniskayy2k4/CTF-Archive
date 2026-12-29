from Crypto.Cipher import AES
from Crypto.Util.number import long_to_bytes
from hashlib import sha256

# Dữ liệu từ đề bài
N = 151708532784988710186354895816447243710932251919277531742510058529452761722432439526454251312377007965942929512494581288744504881159769296873653469521440122432931073443340101324374399582714454128949856004044525971541673007542812412410730741409339131837689130677766341334202879471841791194383321275827852931391
e = 65537
p_hi = 2615850379731327725778203313365784512838922702185011257029931947846122736769634242897120915009678837272252972592332233245419497072070

nonce = bytes.fromhex("8fe6c8d25d0738576b6f6a25")
ciphertext = bytes.fromhex("0094dfe5f358aecb96369cf72731d114bf0a0008cbe1d15b98b30f4fd1492e0ee1567a7fd602dc3ff7aa709ea98e7c06eb261c")
tag = bytes.fromhex("9755d120d8356f29ca31eacff3360ab0")

# Bước 1: Khôi phục p bằng Coppersmith
print("[*] Đang tìm phần còn thiếu của p...")
PR.<x> = PolynomialRing(Zmod(N))
# Công thức: p = p_hi * 2^72 + x (với x là 72 bit cuối bị thiếu)
f = p_hi * (2^72) + x
# X = 2^72 là giới hạn của nghiệm (giá trị lớn nhất có thể của x)
roots = f.small_roots(X=2^72, beta=0.4)

if roots:
    x_0 = int(roots[0])
    p = int(p_hi * (2^72) + x_0)
    print(f"[+] Tìm thấy p = {p}")
    
    # Bước 2: Tính toán các tham số RSA
    q = N // p
    assert p * q == N, "Sai p hoặc q!"
    
    phi = (p - 1) * (q - 1)
    d = int(pow(e, -1, phi))
    
    # Bước 3: Tìm secret và giải mã AES-GCM
    # Đề bài không nói rõ secret là gì nên ta brute-force qua các tham số vừa khôi phục
    possible_secrets = [d, p, q]
    
    for secret in possible_secrets:
        try:
            kdf = sha256(long_to_bytes(secret)).digest()[:16]
            cipher = AES.new(kdf, AES.MODE_GCM, nonce=nonce)
            # Thử giải mã và xác thực tag
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            print(f"[+] Flag: {plaintext.decode()}")
            break
        except ValueError:
            # Nếu sai secret, AES-GCM sẽ quăng lỗi ValueError do không khớp MAC Tag
            continue
else:
    print("[-] Không tìm thấy nghiệm. Kiểm tra lại tham số.")