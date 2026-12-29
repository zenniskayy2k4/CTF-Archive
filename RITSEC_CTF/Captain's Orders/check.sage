import hashlib
from Crypto.Cipher import AES
from Crypto.Util.number import long_to_bytes
from Crypto.Util.Padding import unpad
import sys

print("[*] Setting up field and curve...")
p = 2261564242916331941866620800950935700259179388000792266395655937654553313279
Fp2.<i> = GF(p^2, modulus=x^2 + 1)

A_real = 569794871544541497862538921888299827394396465148697563195841777261936875832
A_imag = 295401618028904719953820488916045576946624177054635520108586448646573628300
A = A_imag * i + A_real
E = EllipticCurve(Fp2,[0, A, 0, 1, 0])

ct = bytes.fromhex("d3e1422444809df143006e9a96ffedd1e80f52e6fad6679484d0a323beca076c")

def try_decrypt(disc_val):
    try:
        norm_val = int(disc_val.norm())
        hash_dat = long_to_bytes(norm_val)
        sha = hashlib.sha256(hash_dat).digest()
        aes = AES.new(sha, AES.MODE_ECB)
        pt = aes.decrypt(ct)
        pt = unpad(pt, 16)
        if b"RS{" in pt or b"RITSEC{" in pt or b"flag{" in pt.lower() or b"}" in pt:
            print("\n[+] SUCCESS! Decrypted Flag:")
            print(pt.decode(errors='ignore'))
            return True
    except:
        pass
    return False

print("[*] Bypassing the 2^248 trap... Finding 25-torsion basis...")
cofactor = 2**249
Q1 = E(0)
Q2 = E(0)

# Randomly hunt for Q1 of order 25
while True:
    P = E.random_point()
    T = cofactor * P
    if not T.is_zero() and (25 * T).is_zero() and not (5 * T).is_zero():
        Q1 = T
        break

# Randomly hunt for Q2 of order 25 (independent of Q1)
while True:
    P = E.random_point()
    T = cofactor * P
    if not T.is_zero() and (25 * T).is_zero() and not (5 * T).is_zero():
        w = Q1.weil_pairing(T, 25)
        if w.multiplicative_order() == 25:
            Q2 = T
            break

print("[*] Basis found! Collecting all 36 cyclic subgroups of order 5 and 25...")
odd_kernels =[]

# Sinh tất cả 6 subgroup bậc 5
for b in range(5):
    K = 5 * Q1 + b * (5 * Q2)
    if not K.is_zero(): odd_kernels.append(K)
odd_kernels.append(5 * Q2)

# Sinh tất cả 30 subgroup bậc 25
for b in range(25):
    K = Q1 + b * Q2
    if not K.is_zero(): odd_kernels.append(K)
for a in range(0, 25, 5):
    K = a * Q1 + Q2
    if not K.is_zero(): odd_kernels.append(K)

print(f"[*] Total {len(odd_kernels)} odd subgroups.")
print("[*] Brute-forcing Isogenies (this will be extremely fast!)...")

for K in odd_kernels:
    try:
        iso = E.isogeny(K)
        disc = iso.kernel_polynomial().discriminant()
        if try_decrypt(disc):
            sys.exit(0)
    except Exception as e:
        pass

print("[-] Not found in pure 25-torsion. Checking combination with 2-torsion...")
# Backup plan: Đề phòng Flag bị trộn thêm với Isogeny bậc 2
R.<x> = PolynomialRing(Fp2)
roots = (x^3 + A*x^2 + x).roots()
T2_list =[]
for r, _ in roots:
    y_val = sqrt(r^3 + A*r^2 + r)
    T2_list.append(E(r, y_val))

for K_odd in odd_kernels:
    for T2 in T2_list:
        K = K_odd + T2
        try:
            iso = E.isogeny(K)
            disc = iso.kernel_polynomial().discriminant()
            if try_decrypt(disc):
                sys.exit(0)
        except:
            pass

print("[-] Flag not found.")