from Crypto.Util.number import bytes_to_long, long_to_bytes
from tqdm import trange

print("========== [ATTACKER] SOLVING ==========")

# Dữ liệu từ chall.txt
p = 61996545789950044511807056126248141945304434838920379595334089328489467238193

# Hệ số từ hints = [A*z2 + B, C*z2 + D]
A_hint = ZZ(60063441005095171597098858010795632629468865189663817083811738261468640425838)
B_hint = ZZ(18190931364402322785572512418893267163264663934344191594397727140941016963494)
C_hint = ZZ(1933104784854872914708198115452509315835569649256562511522351067020826812355)
D_hint = ZZ(22576394155028824954295303146749596176130404633621215135608577696849350286187)

C0_hint = ZZ(504431219805193233494638855346643150)
C1_hint = ZZ(437561477922777662981107858757923689)

E = 1337^31337

# ==========================================
# 1. Khôi phục đa thức tối tiểu
# ==========================================
u = (B_hint - D_hint) * inverse_mod(A_hint, p) % p
N = p^2 - 1
g = 1337
m = N // g

PR.<x> = PolynomialRing(GF(p))
v_correct = None
for v_test in range(1, 10000):
    poly = x^2 + u*x + v_test
    if poly.is_irreducible():
        S.<X> = PR.quotient(poly)
        if (A_hint*X + B_hint)^m == 1:
            v_correct = v_test
            break

print(f"[+] Khôi phục v = {v_correct}")

# ==========================================
# 2. Khởi tạo GF(p^2) và tìm Eigenvalues
# ==========================================
poly = x^2 + u*x + v_correct
Fp2.<z2> = GF(p^2, modulus=poly)
mu1 = A_hint*z2 + B_hint
mu2 = C_hint*z2 + D_hint

d_inv = inverse_mod(E, m)
v_base = mu1^d_inv

# Tìm phần tử sinh chuẩn xác của nhóm bậc 1337
while True:
    R_rand = Fp2.random_element()
    r = R_rand^m
    if r != 1 and r^7 != 1 and r^191 != 1:
        break

valid_lambdas =[]
for k in range(1337):
    l1 = v_base * (r^k)
    l2 = l1^p
    Tr = ZZ(l1 + l2)
    if Tr < 2^129:
        valid_lambdas.append((l1, l2))

assert len(valid_lambdas) == 1
l1, l2 = valid_lambdas[0]
print(f"[+] Tr(M) = {ZZ(l1 + l2)}")

Det = ZZ(l1 * l2)
Tr = ZZ(l1 + l2)

# ==========================================
# 3. Tính hệ số Cayley-Hamilton
# ==========================================
alpha = ZZ((mu1 - mu2) / (l1 - l2))
beta = ZZ(mu1 - alpha * l1)
alpha_inv = inverse_mod(alpha, p)

# ==========================================
# 4. TÌM b BẰNG LATTICE VÀ TỔ HỢP TUYẾN TÍNH
# ==========================================
print("\n[+] Đang thiết lập Lattice và tìm b...")
lattice_b = Matrix(QQ, [
    [1, 0, 0, 1],
    [0, 1, 0, -alpha],
    [0, 0, 1, C1_hint*(10^41)],
    [0, 0, 0, p]
])


weight = diagonal_matrix(QQ,[QQ(1)/(2^137), QQ(1)/(2^128), 1, 2^333])
lattice_b *= weight
reduced_basis_b = lattice_b.LLL()
reduced_basis_b /= weight

for row_b in reduced_basis_b:
    print(row_b)

valid_b =[]
for i in range(-64, 65, 1):
    for j in trange(-64, 65, 1, leave=False):
        val = int(abs(i*reduced_basis_b[0, 1] + j*reduced_basis_b[1, 1] + reduced_basis_b[2, 1]))

        result = long_to_bytes(val)
        if len(result) == 16 and result.isascii():
            valid_b.append(val)
            print(long_to_bytes(int(val)))

valid_b = list(set(valid_b))
print(f"[!] Tìm thấy các ứng viên b: {valid_b}")

# # ==========================================
# # 5. TÌM a BẰNG LATTICE VÀ TỔ HỢP TUYẾN TÍNH
# # ==========================================
# print("\n[+] Đang thiết lập Lattice và tìm a...")
# lattice_a = Matrix(QQ, [
#     [1, 0, 0, 1],
#     [0, 1, 0, -alpha],
#     [0, 0, 1, C0_hint*(10^41) - beta],
#     [0, 0, 0, p]
# ])

# lattice_a *= weight
# reduced_basis_a = lattice_a.LLL()
# reduced_basis_a /= weight

# for row_a in reduced_basis_a:
#     print(row_a)

# valid_a =[]
# for i in range(-32, 33, 1):
#     for j in trange(-32, 33, 1, leave=False):
#             val = int(abs(i*reduced_basis_a[0, 1] + j*reduced_basis_a[1, 1] + reduced_basis_a[2, 1]))

#             result = long_to_bytes(val)
#             if len(result) == 16 and result.isascii():
#                 valid_a.append(val)
#                 print(long_to_bytes(int(val)))

# valid_a = list(set(valid_a))
# print(f"[!] Tìm thấy các ứng viên a: {valid_a}")

# # ==========================================
# # 6. TÍNH c, d VÀ XUẤT FLAG
# # ==========================================
# print("\n[+] Đang xác thực và khôi phục Flag...")

# for a in valid_a:
#     d = int(Tr - a)
    
#     d_bytes = long_to_bytes(abs(d))

#     if len(d_bytes) == 16 and d_bytes.isascii():
#         for b in valid_b:
#             c = ((a * d - Det) * inverse_mod(b, p)) % p
#             c_bytes = long_to_bytes(int(c))
#             if len(c_bytes) == 16 and c_bytes.isascii():
#                 flag = b"BKISC{" + long_to_bytes(a) + long_to_bytes(b) + c_bytes + d_bytes + b"}"
#                 print(f"[*] RECOVERED FLAG: {flag.decode()}")


# print(C1_hint*(10^41) % p)
# print((C0_hint*(10^41) - beta) % p)

R = PolynomialRing(Zmod(int(valid_b[0])), name = 'x')
x = R.gen()

valid_a =[]
for i in trange(-16, 17, 1, leave=False):
    f = x^2 - int(Tr)*x + int(Det) + i*p
    root_list = f.roots(multiplicities=False)

    if root_list == []: continue

    for root in root_list:
        for j in range(4):
            val = int(root) + j*int(valid_b[0])
            result = long_to_bytes(val)
            
            if len(result) == 16 and result.isascii():
                valid_a.append(val)
                print(long_to_bytes(int(val)))

valid_a = list(set(valid_a))
print(f"[!] Tìm thấy các ứng viên a: {valid_a}")

for a in valid_a:
    d = int(Tr - a)
    
    d_bytes = long_to_bytes(abs(d))

    if len(d_bytes) == 16 and d_bytes.isascii():
        for b in valid_b:
            c = ((a * d - Det) * inverse_mod(b, p)) % p
            c_bytes = long_to_bytes(int(c))
            if len(c_bytes) == 16 and c_bytes.isascii():
                flag = b"BKISC{" + long_to_bytes(a) + long_to_bytes(b) + c_bytes + d_bytes + b"}"
                print(f"[*] RECOVERED FLAG: {flag.decode()}")