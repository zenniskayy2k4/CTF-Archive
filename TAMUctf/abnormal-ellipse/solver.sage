from sage.all import *
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import padding

# --- Thông số từ đề bài ---
p = 57896044618658103051097247842201434560310253892815534401457040244646854264811
a = 57896044618658103051097247842201434560310253892815534336455328262589759096811
b = 6378745995050415640528904257536000

G_coords = (46876917648549268272641716936114495226812126512396931121066067980475334056759, 29018161638760518123770904309639572979634020954930188106398864033161780615057)
PA_coords = (41794565872898552028378254333448511042514164360566217446125286680794907163222, 28501067479064047326107608780246105661757692260405498327414296914217192089882)
PB_coords = (832923623940209904267388169663314834051489004894067103155141367420578675552, 7382962163953851721569729505742450736497607615866914193411926051803583826592)
enc_data = bytes.fromhex("e31e0e638110d1e5c39764af90ac6194c1f9eaabd396703371dc2e6bb2932a18d824d86175ab071943cba7c093ccc6c6")
iv = bytes.fromhex("478876e42be078dceb3aee3a6a8f260f")

def smart_attack(P, Q, p):
    """Giải Q = d*P trên Anomalous Curve (E.order == p)"""
    E = P.curve()
    # Lift đường cong lên trường số p-adic Qp với độ chính xác 2
    Eqp = EllipticCurve(Qp(p, 2), [Integer(E.a4()), Integer(E.a6())])
    
    # Hàm hỗ trợ lift điểm và kiểm tra tọa độ y
    def lift_point(pt):
        pt_qp = Eqp.lift_x(Integer(pt[0]))
        if GF(p)(pt_qp[1]) != GF(p)(pt[1]):
            pt_qp = -pt_qp
        return pt_qp

    P_qp = lift_point(P)
    Q_qp = lift_point(Q)

    # Sử dụng formal group logarithm
    # Công thức: d = (log(p*Q_qp) / p) / (log(p*P_qp) / p) mod p
    def phi(pt):
        # p*pt đưa điểm vào kernel của reduction, nơi formal group log hội tụ
        p_pt = p * pt
        x, y = p_pt.xy()
        t = -x/y
        return Eqp.formal_group().log()(t) / p

    return (phi(Q_qp) / phi(P_qp)).residue()

# --- Thực thi ---
E = EllipticCurve(GF(p), [a, b])
# Kiểm tra nếu đường cong thực sự là anomalous
if E.order() != p:
    print("[-] Đường cong này không phải anomalous! Smart's attack sẽ không hoạt động.")
else:
    print("[+] Xác nhận đường cong Anomalous. Đang tấn công...")
    
    G = E(G_coords)
    PB = E(PB_coords)
    PA = E(PA_coords)

    dB = int(smart_attack(G, PB, p))
    print(f"[+] Tìm thấy Private Key dB: {dB}")

    # Tính Shared Secret s = (dB * PA).x
    S = dB * PA
    s_val = int(S[0])

    # Giải mã AES
    key = hashlib.sha256(int(s_val).to_bytes((s_val.bit_length() + 7) // 8, 'big')).digest()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_flag = decryptor.update(enc_data) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    flag = unpadder.update(padded_flag) + unpadder.finalize()
    print(f"[*] Flag: {flag.decode()}")