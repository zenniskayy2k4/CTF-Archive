from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from Crypto.Util.number import long_to_bytes, bytes_to_long, inverse

# --- Dữ liệu đầu vào ---
n = 71016310005824589926747341243598522145452505235842335510488353587223142066921470760443852767377534776713566052988373656012584808377496091765373981120165220471527586994259252074709653090148780742972203779666231432769553199154214563039426087870098774883375566546770723222752131892953195949848583409407713489831
e = 65537
D = 9478993126102369804166465392238441359765254122557022102787395039760473484373917895152043164556897759129379257347258713397227019255397523784552330568551257950882564054224108445256766524125007082113207841784651721510041313068567959041923601780557243220011462176445589034556139643023098611601440872439110251624
c = 1479919887254219636530919475050983663848182436330538045427636138917562865693442211774911655964940989306960131568709021476461747472930022641984797332621318327273825157712858569934666380955735263664889604798016194035704361047493027641699022507373990773216443687431071760958198437503246519811635672063448591496
s = 485391067385099231898174017598

def hkdf_mask(secret, length):
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=b"rsa-d-mask", backend=default_backend())
    return hkdf.derive(secret)

# 1. Khôi phục d
# Trong generate.py: length = d.bit_length() // 8
# Ta sẽ thử một vài giá trị length quanh 128 (độ dài của n/8)
found_d = False
for length in [128, 127]:
    mask = hkdf_mask(long_to_bytes(int(s)), length)
    d = int(D) ^^ bytes_to_long(mask)
    
    # Kiểm tra d bằng cách thử phân tích n
    # Nếu d đúng, ed - 1 sẽ chia hết cho phi(n)
    try:
        def factorize_n(n, e, d):
            k = e * d - 1
            if k % 2 != 0: return None
            for _ in range(100):
                a = ZZ.random_element(2, n - 1)
                if gcd(a, n) > 1: return None
                t = k
                while t % 2 == 0:
                    t //= 2
                    x = pow(a, t, n)
                    if x > 1:
                        y = gcd(x - 1, n)
                        if 1 < y < n:
                            return y, n // y
            return None

        factors = factorize_n(Integer(n), Integer(e), Integer(d))
        if factors:
            q1, q2 = factors
            found_d = True
            print(f"[+] Khôi phục d thành công với length={length}")
            break
    except:
        continue

if not found_d:
    print("[-] Không tìm thấy d. Vui lòng kiểm tra lại s hoặc mask length.")
    exit()

# 2. Giải mã Rabin
print("[*] Đang giải mã Rabin để tìm flag...")
# Sử dụng hàm căn bậc hai của Sage (tự động dùng Tonelli-Shanks nếu cần)
mq1 = Mod(c, q1).sqrt(all=True)
mq2 = Mod(c, q2).sqrt(all=True)

# Kết hợp bằng CRT
results = []
for r1 in mq1:
    for r2 in mq2:
        res = crt([Integer(r1), Integer(r2)], [Integer(q1), Integer(q2)])
        results.append(res)

for res in results:
    msg = long_to_bytes(int(res))
    if b"gigem" in msg:
        print(f"FLAG: {msg.decode()}")
    else:
        # Debug nếu không tìm thấy chuỗi gigem
        try:
            print(f"Thử nghiệm: {msg.decode()}")
        except:
            pass