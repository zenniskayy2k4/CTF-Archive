import hashlib
from Crypto.Cipher import AES
from Crypto.Util.number import long_to_bytes

# --- 1. Load Data ---
n_a = 82903356807644427511291773761378922029422611188358047221553242122036418386827855049155897729546477938247313902660497920739772848211750220810305389462531416989902465358554269027958064039184653500900006367700415049531522135923953913623036666133850180216800164771855523020348739786879677601906911639097689182081
hint_a = 2473957629125585196443465742830204773124470235023864499097528953490681406006927518435938920617611579924972782017848204307269253415431

n_b = 107693247573615587212525584706568693993099179606983949136202089061406798764011406480235984479240850691625367556983167985115165928905604153325248509543731943152972760410543712964765951487352495603406654638792938909747835320662033945154261022711277503725296902639416639681217584931348322829694077692764339287931
hint_b = 8323136952560429531827321572791762454121167757363054897308938675603963868132925956974213137032081376425627149514834712272012976728
e = 65537

def ultimate_coppersmith_sweeper(n, hint, name):
    print(f"[*] Sweeping all possible mathematical models for {name}...")
    PR.<x> = PolynomialRing(Zmod(n))
    
    # Kịch bản 1: Mất các bit nhị phân ở cuối (Standard Binary Low Bits Lost)
    for k in range(0, 300):
        p_msb = hint << k
        f = x + p_msb
        # Tự động tính toán tham số Beta chuẩn
        b = (hint.bit_length() + k) / float(n.bit_length()) - 0.005
        if b < 0.3: b = 0.3
        if b >= 1.0: b = 0.99
        
        try:
            roots = f.small_roots(X=2**(k+2), beta=b)
            for r in roots:
                x0 = int(r)
                if x0 > n // 2: x0 -= n
                p = p_msb + x0
                if p > 1 and n % p == 0:
                    print(f"[+] Found {name}! (Binary shift, k={k} bits)")
                    return p
        except Exception:
            pass

    # Kịch bản 2: Tác giả cắt chuỗi ở hệ thập phân (Base-10 Decimal Digits Lost)
    for k in range(1, 150):
        p_msb = hint * (10**k)
        f = x + p_msb
        b = int(p_msb).bit_length() / float(n.bit_length()) - 0.005
        if b < 0.3: b = 0.3
        if b >= 1.0: b = 0.99
        
        try:
            roots = f.small_roots(X=10**(k+1), beta=b)
            for r in roots:
                x0 = int(r)
                if x0 > n // 2: x0 -= n
                p = p_msb + x0
                if p > 1 and n % p == 0:
                    print(f"[+] Found {name}! (Decimal shift, k={k} digits)")
                    return p
        except Exception:
            pass

    # Kịch bản 3: Mất các bit nhị phân ở đầu (Binary High Bits Lost)
    hint_bits = int(hint.bit_length())
    try:
        inv = pow(2**hint_bits, -1, int(n))
        f_base = x + hint * inv
        
        for k in range(1, 300):
            b = (hint_bits + k) / float(n.bit_length()) - 0.005
            if b < 0.3: b = 0.3
            if b >= 1.0: b = 0.99
            
            roots = f_base.small_roots(X=2**(k+2), beta=b)
            for r in roots:
                x0 = int(r)
                if x0 > n // 2: x0 -= n
                p = (x0 << hint_bits) + hint
                if p > 1 and n % p == 0:
                    print(f"[+] Found {name}! (High bits lost, k={k} bits)")
                    return p
    except Exception:
        pass

    return None

# --- 2. Truy tìm p_a và p_b ---
p_b = ultimate_coppersmith_sweeper(n_b, hint_b, "p_b")
p_a = ultimate_coppersmith_sweeper(n_a, hint_a, "p_a")

if not p_a or not p_b:
    print("[-] Tác giả giấu quá kỹ, các mô hình toán học không tìm thấy.")
    exit()

# --- 3. Khôi phục Private Parameters và Master Secret ---
q_a = n_a // p_a
d_a = int(pow(e, -1, (p_a - 1) * (q_a - 1)))

q_b = n_b // p_b
d_b = int(pow(e, -1, (p_b - 1) * (q_b - 1)))

nonce = bytes.fromhex("492d206feb1c86188589bb46")
ciphertext = bytes.fromhex("4bbbb06c1b54b2bca2eab8f6cd2e7bb90f269bf7f8a7661ef84f78a554bbc6dca350f70e2f0df47add8bca0a131ac821bdf20f97e5e20215")
tag = bytes.fromhex("02d3cd6b6aaa54d7026029a16fba111b")

def get_formats(val):
    return[
        str(val).encode(),
        long_to_bytes(val),
        hex(val)[2:].encode()
    ]

# The hint implies: "After recovering the private parameters, a master secret was formed from them"
keys_a =[d_a, p_a, q_a]
keys_b =[d_b, p_b, q_b]

print("\n[*] Vét cạn các tổ hợp ghép Master Secret...")
for ka in keys_a:
    for kb in keys_b:
        for fa in get_formats(ka):
            for fb in get_formats(kb):
                # Theo "secret1 || secret2"
                for sep in[b"", b"||"]:
                    for sec in [fa + sep + fb, fb + sep + fa]:
                        # 1sha256(secret1 || secret2)6 -> lấy 16 byte đầu của KDF
                        key = hashlib.sha256(sec).digest()[:16]
                        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
                        try:
                            pt = cipher.decrypt_and_verify(ciphertext, tag)
                            print("\n" + "="*40)
                            print("[+] THÀNH CÔNG! ĐÂY LÀ FLAG CỦA BẠN:")
                            print(pt.decode())
                            print("="*40)
                            exit()
                        except ValueError:
                            pass

print("[-] Không tìm ra cách ghép Master Secret hợp lệ.")