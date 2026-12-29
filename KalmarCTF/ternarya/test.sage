import os
os.environ['TERM'] = 'linux'

import json
from pwn import *

# --- Khởi tạo các tham số đường cong elliptic (giống với server) ---
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
q = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
K = GF(p)
F = GF(q)
a = K(0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc)
b = K(0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b)
E = EllipticCurve(K, (a, b))
E.set_order(q)

G = E(
    0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296,
    0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
)
H = E(
    0x3572dd8996acc4c4b9ea5c61363292dd9b2d36cc4e644fa4454aad7eea6a90ea,
    0xab16f00d7fdc72d4d65401d97d4f1b3d6f5790b67a045e27659b215d7e529690
)

def com(v, r):
    return F(v) * G + F(r) * H

# Số bit tối đa của challenge x trong trường F(q)
N = 256

# --- Logic của Prover Gian Lận ---
class MaliciousProver:
    def __init__(self, bit_index):
        self.m = F(3) # Chọn m = 3 (không thuộc 0, 1, 2 để qua check cuối)
        self.r = F.random_element()
        self.a = F.random_element()
        self.rCa = F.random_element()
        self.rCx = F.random_element()
        self.rC0 = F.random_element()
        
        self.bit_index = bit_index
        self.root = F(2)^bit_index # Nghiệm thứ hai của phương trình, nghiệm kia là 0

    def get_commitment(self):
        return com(self.m, self.r)

    def A(self):
        a = self.a
        Ca = com(a, self.rCa)
        
        # Thao túng m_Cx và m_C0 để phương trình có nghiệm là 0 và 2^i
        m_Cx = -9*a - 6*self.root
        m_C0 = -3*a^2
        
        Cx = com(m_Cx, self.rCx)
        C0 = com(m_C0, self.rC0)
        return [Ca, Cx, C0]

    def Z(self, xi):
        # xi sẽ được truyền vào là 0 hoặc 2^i tùy thuộc vào bit của challenge x
        f = xi * self.m + self.a
        s = (xi - f) * (2*xi - f)
        za = xi * self.r + self.rCa
        zb = s * self.r + xi * self.rCx + self.rC0
        return [f, za, zb]

# --- Bắt đầu khai thác ---
provers = [MaliciousProver(i) for i in range(N)]

# Chỉnh sửa dòng này tùy theo target: 
io = remote('18gl28lijnivzifyp0y2.c3.chal-kalmarc.tf', 1337, ssl=True)
# io = process(['sage', 'server.sage'])

def send_json(data):
    io.sendline(json.dumps(data).encode())

# Bước 1: Gửi 256 commitments
print("[+] Đang đợi yêu cầu 'provide commitments'...")
io.recvuntil(b'"provide commitments"\n')

Cs_points = [p.get_commitment() for p in provers]
Cs_export = [[int(P.xy()[0]), int(P.xy()[1])] for P in Cs_points]
send_json(Cs_export)

# Bước 2: Gửi messages vòng 1 (A)
print("[+] Đang đợi yêu cầu 'provide first round messages'...")
io.recvuntil(b'"provide first round messages"\n')

As_points = [p.A() for p in provers]
As_export = [[[int(P.xy()[0]), int(P.xy()[1])] for P in A] for A in As_points]
send_json(As_export)

# Bước 3: Nhận challenge x từ server
x_val = int(io.recvline().decode().strip())
print(f"[+] Đã nhận challenge x: {hex(x_val)}")

# Bước 4: Phân rã x thành các bit và phản hồi
xs_vals = []
Zs_export = []

for i in range(N):
    # Lấy bit thứ i của x
    bit = (x_val >> i) & 1
    
    # Nếu bit = 1, x_i = 2^i. Nếu bit = 0, x_i = 0.
    xi = F(2)^i if bit == 1 else F(0)
    xs_vals.append(int(xi))
    
    # Tạo bằng chứng Z tương ứng với xi đã chọn
    Z = provers[i].Z(xi)
    Zs_export.append([int(z) for z in Z])

send_json([xs_vals, Zs_export])

# Bước 5: Gửi các giá trị mở cam kết (m, r)
print("[+] Đang đợi server xác minh bằng chứng...")
io.recvuntil(b'"proofs okay"\n')

opens_export = [[int(p.m), int(p.r)] for p in provers]
send_json(opens_export)

# Bước 6: Lấy cờ
print("[+] Đang nhận cờ...")
flag = io.recvline().decode().strip()
print(f"\n[!] FLAG TÌM THẤY: {flag}")