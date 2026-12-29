from sympy.ntheory.modular import crt
from sympy import sqrt_mod
from Crypto.Util.number import long_to_bytes, inverse
from Crypto.Cipher import AES

# Các thông số từ enc.enc
p = 240216054091197400064972999812429686881
c = 41857999666904709325391374420372856847
a = 202528927977825293762893890130927217592

m_list = [20486509, 20173, 129229, 31567, 977507, 1410697, 4478153, 25335361, 207931, 21067, 95143, 223463, 222389, 22926451]
s_list = [18634872, 15972, 3703, 16733, 933646, 130773, 2527802, 16399734, 138206, 11010, 67592, 4896, 109323, 19843815]

# 1. Khôi phục k bằng CRT và lấy X, Y nguyên vẹn (Intact)
k, M = crt(m_list, s_list)
X = k % p
Y = (k // p) % p

print(f"[*] Đã cứu xuất thành công phần dữ liệu nguyên vẹn:")
print(f"    X (Lane 0) = {X}")
print(f"    Y (Lane 1) = {Y}")

# 2. Khôi phục Z^4 từ các phương trình Jacobian (Bao gồm chuẩn và Twist)
print("\n[*] Đang sử dụng Đại số để khôi phục phần Z bị sụp đổ...")
Z4_candidates = {
    "Jacobian Standard": (Y**2 - X**3) * inverse(a * X % p, p) % p,
    "Jacobian Twist (c*Y^2)": (c * Y**2 - X**3) * inverse(a * X % p, p) % p,
    "Jacobian Twist (a*c*X)": (Y**2 - X**3) * inverse(a * c * X % p, p) % p
}

keys_to_try = {}

# Giải Z^2 và tìm tọa độ Affine x, y
for name, Z4 in Z4_candidates.items():
    Z2 = sqrt_mod(Z4, p)
    if Z2 is None:
        continue
        
    print(f"    [+] Tìm thấy nghiệm Z hợp lệ cho đường cong: {name}")
    
    # Một số chính phương modulo p luôn có 2 căn bậc 2
    for root_Z2 in [Z2, p - Z2]:
        # Tọa độ x Affine = X / Z^2
        x_aff = (X * inverse(root_Z2, p)) % p
        keys_to_try[f"{name} (x only)"] = long_to_bytes(x_aff, 16)
        
        # Nếu cần cả y (y = Y / Z^3), ta tính căn bậc 2 của Z2 để lấy Z
        Z = sqrt_mod(root_Z2, p)
        if Z is not None:
            for root_Z in [Z, p - Z]:
                y_aff = (Y * inverse(pow(root_Z, 3, p), p)) % p
                keys_to_try[f"{name} (x + y)"] = long_to_bytes(x_aff, 16) + long_to_bytes(y_aff, 16)

# Payload từ enc.enc
nonce = bytes.fromhex("a2edde60ebbcceb7a0d3a14c")
ct_full = bytes.fromhex("255941a1338e08282443ae04c0a8f8bf0c937d1dc6a60e090b3a0af5ae307e8c3079b4256204874ff23c2a208895b41fe98500898e4b9b22afd8")
ct = ct_full[:-16]
tag = ct_full[-16:]

print("\n[*] Bắt đầu bẻ khóa Payload bằng các tọa độ thực...")
for desc, key in keys_to_try.items():
    try:
        cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
        pt = cipher.decrypt_and_verify(ct, tag)
        print(f"\n[+] BOOM! THÀNH CÔNG VỚI ĐƯỜNG CONG: {desc}")
        print(f"[+] FLAG: {pt.decode('utf-8')}")
        break
    except Exception:
        pass
        
    if len(key) == 32:
        try:
            from Crypto.Cipher import ChaCha20_Poly1305
            cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
            pt = cipher.decrypt_and_verify(ct, tag)
            print(f"\n[+] BOOM! THÀNH CÔNG (ChaCha20) VỚI ĐƯỜNG CONG: {desc}")
            print(f"[+] FLAG: {pt.decode('utf-8')}")
            break
        except Exception:
            pass
else:
    print("[-] Hmm, toán học đúng 100% rồi, nếu fail chỉ có thể do cách ghép byte!")