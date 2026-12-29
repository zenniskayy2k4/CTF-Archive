import base64
from Crypto.Cipher import AES
from Crypto.Util.number import long_to_bytes, bytes_to_long
from Crypto.Util.Padding import unpad
import gmpy2
import hashlib

# Dữ liệu
n = 0x752a94a112ba0ce096f47934dac094d3d07b8c036613938142c0d4c15fc82692eee38d2457dd8d16472c4ddbe8cb5e2a6331e0ca0351094fc9516559768ebfe44509154d64116fa1fe1daf698413d37c9fe3406555f3190e29d99bee0cdd663d531c8e818f2686c7ad24338b4e93c6bfbd1b5a6dc5161316b2cb9ac1ae05a4ac43fdeb3b024b2e00dfcd87069ea1645996d9ad16ac3a9697414c17279112303a1d21136a99dc47628e15a3d6e18779de7aec310331dff1a81871b03e214de09f56c0f3de02f9f399be4ebc094f34b578d311a8b48e9c6cf2fa2f4e321f1dab0a99e5b9d99464c19452d9cc21544ac8e32fb9f13d1b2990758de0876de465cbd3632f846ef49fd7b97abee2ce529cfbc75a0d0792df6cc8091198134e9f646cf7d33c85c4ddd2c4b9a248c2c470d7369ebc7245bcec049455da2ceb742b26058514418398149d03cd1ad74a997375d0462a43e73aa62fc1f7e0dcc67e8f1559073074b9b8d3c37edfcfce67fd1822227933c5a14425d76119fc0a25da4c059761c86bc3077c4d096d9b9f6ae2faf728dbf24d48fa74d99c8c0d8780d2963ca9eccef0dd847ce22fc5b13793981257a9d4dd1af965e9baa5bd9fc4e3321cf8c6fd9871e342e5ae0dff19ab6e9fd8e14b5cc766b92df3306ef63af248b019528928644007c17e31918f9fdf10daeadc1eb8abeb6297bdc8f8e9b27c591f12159479
e = 65537
ct_b64 = "MVoAMG4KRlXdSxEtVL/GpwXWyelWmAsJJhMnPaTzF2Hhjm/h/vkHJKQIyHSld2XuB6Q0sWq/TN1dkSePEB1oq6ugzMcgp5VQ9Xn0mOCn1GZ7fP3bKUVD6mG1bt3dkHxzlAT7v6c6xKaTtJJKTV3JXnB2u3duW4dCrFyassEjHM1PEML3CWqJBrgxnlTIYI4i9ydwg1MF1fTOBTm2KLlQ6rIGnBWcGwg4k+8I7e0mIbhod53w3FzIPXePv0ONVp+HBn4XsICwEHhJLXixmHcEz0jxwCgRdz9qr+Ur1pOaVuKN/26cwpYdVTlY5Fk7KapoV3Ews69353gCa+QYiJtzuwr1uFTBe74GfZZ8xzxFK51TnMbqB1M5cpzBK8/TK+ES/+yy1R4jsGkQ4i7Qz0oAsqBoNExSaLsNgwzZe4dYRE2BwDy2tW2QAYFUeU+SVjUb2BI67QtQYl2g+GB0kAMzbcRFr/kykIHqqb2N05BxgRrtsFjq2zWvpJJ71OFCrWVg8IzO7N+WUXFFyFv7ZfdnKOhC/iPNNmLbJXa3Gul89Fa6VyvCJw6lA/t7QCsjtcVG7ox51JAvoHhw5FLIpT+wmfq969iUujkXzLpjyXBVrfnEdjRt61zGEd3tmWIYst721GcKnbxKBehxwpseDBYR0hJRy+CIf5SnrP6/Blq55cQ="
ct2_int = 404414009705320376720230198689771066075146674205883710468978806896281340650878594017200425981681890380366370226399449912122968918449630926793984951027141661298495254430129378518455325472343563808509357862255002253130520963783438168776792892010671535395235802275558038209496282695835173831821414873995229638616774881131770084239828272157207243354672362389444215754089817692774700396746371251521383978706476854022880803034038848793965897297901227997180295526183354154735022636502976835883325248487577602551733004160067759632939645350275026873914079781417816947111742372104954031889430133230191077283495385536217438209316955409510057955959992935192549905528550746284425129658438369653425747281537783513943835848944310576271938616669630761850382197234458204131557902476502754330748787826273173505918046985077444968465621937421779708957050366096593710656881426941305601178532724401307619245858639192495689622547124363706617649783542689658694783292937013958613245008333169076588920525761856291503842995048238476639942961502159968566197832663972668790774161024601688055891387344198305602101250311024522681869605333361874248362183423379452504447655424801654840949884804366528248408069204795681665069805951785583891874071452950520398196229588
iv = base64.b64decode("XSCnpZLyN1Oin7F67hOKWQ==")
flag_ct = base64.b64decode("n+H1n3ezKEm0ulyLMcp/ShxLZAddKX7y848o/Lf/56qDev/DPBz+IRcJ14yHWGOuodMaMwyLZi9er7slNa+QMw==")

# Phân tích thừa số (đã biết n = p^2)
p = gmpy2.isqrt(n)
if p * p == n:
    print("[+] Xác nhận: n là số chính phương (n = p^2)")
    # Với n = p^2, phi(n) = p*(p-1)
    phi = p * (p - 1)
else:
    # Nếu không phải p^2 thì dùng Fermat như cũ
    print("[*] n không phải số chính phương, dùng Fermat...")
    a = gmpy2.isqrt(n) + 1
    while True:
        b2 = a*a - n
        if gmpy2.is_square(b2):
            p = a - gmpy2.isqrt(b2)
            q = a + gmpy2.isqrt(b2)
            phi = (p-1)*(q-1)
            break
        a += 1

d = gmpy2.invert(e, phi)

def try_decrypt(ciphertext_int):
    m_int = pow(ciphertext_int, d, n)
    m_bytes = long_to_bytes(m_int)
    
    # Thử các độ dài key AES phổ biến (32 bytes cho AES-256)
    possible_keys = [m_bytes[-32:], m_bytes[:32], m_bytes]
    
    for key in possible_keys:
        if len(key) < 16: continue
        try:
            # Nếu key quá dài thì cắt lấy 32 bytes
            actual_key = key[:32]
            cipher = AES.new(actual_key, AES.MODE_CBC, iv=iv)
            dec = unpad(cipher.decrypt(flag_ct), AES.block_size)
            return dec.decode()
        except:
            continue
    return None

print("[*] Đang thử giải mã ct (base64)...")
res1 = try_decrypt(bytes_to_long(base64.b64decode(ct_b64)))
if res1:
    print(f"\n[!!!] FLAG: {res1}")
else:
    print("[*] ct không khớp, đang thử giải mã ct2 (integer)...")
    res2 = try_decrypt(ct2_int)
    if res2:
        print(f"\n[!!!] FLAG: {res2}")
    else:
        # Trường hợp cuối: Key có thể là Hash của p
        print("[*] Thử dùng SHA256 của p làm key...")
        key = hashlib.sha256(long_to_bytes(p)).digest()
        try:
            cipher = AES.new(key, AES.MODE_CBC, iv=iv)
            res3 = unpad(cipher.decrypt(flag_ct), AES.block_size)
            print(f"\n[!!!] FLAG: {res3.decode()}")
        except:
            print("[-] Vẫn chưa tìm ra flag. Hãy kiểm tra lại dữ liệu đầu vào.")