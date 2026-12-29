from pwn import remote
import ast
import re
import struct
import operator
import itertools
import time

def get_array(line):
    s = line.split(b':')[1].strip()
    return ast.literal_eval(s.decode())

def poly_matrix(b):
    M = Matrix(ZZ, 8, 8)
    for i in range(8):
        for j in range(8):
            if i >= j:
                M[i, j] = b[i - j]
            else:
                M[i, j] = -b[8 + i - j]
    return M

try:
    from pwn import context
    context.log_level = 'error'
except:
    pass

print("[*] Connecting to server...")
r = remote('chall.blackpinker.com', 20317)
r.recvuntil(b'===')
r.recvline()

r.sendline(b'EVALSUM')
b0 = get_array(r.recvline())
s0 = get_array(r.recvline())
b1 = get_array(r.recvline())
s1 = get_array(r.recvline())

r.sendline(b'PARAMS')
r.recvuntil(b'q: ')
q = int(r.recvline().strip())
r.recvuntil(b'q0: ')
q0 = int(r.recvline().strip())
r.recvuntil(b'Encrypted flag: ')
enc_flag = r.recvline().strip().decode()

r.sendline(b'CHALLENGE 1 0')
out = r.recvall()
e0 = int(re.search(br'E\[0\]: (-?\d+)', out).group(1))
e1 = int(re.search(br'E\[1\]: (-?\d+)', out).group(1))

print("[*] Data collected! Building Lattice...")

b0 = [x if x < 100 else -1 for x in b0]
b1 = [x if x < 100 else -1 for x in b1]

M0 = poly_matrix(b0)
M1 = poly_matrix(b1)
U = M1 * vector(ZZ, s0) - M0 * vector(ZZ, s1)
V = vector(ZZ, [(u % q0 + q0//2) % q0 - q0//2 for u in U])

B = Matrix(ZZ, 8, 14)
for i in range(8):
    for j in range(6):
        B[i, j] = M1[i, j+2]
    for j in range(8):
        B[i, 6+j] = -M0[i, j]

Y_prime = vector(ZZ, 8)
K0_known = vector(ZZ, [e0, e1])
term = M1[:, 0:2] * K0_known
for i in range(8):
    Y_prime[i] = V[i] - term[i]

M_weight = 100000
W_weight = 100

L = Matrix(ZZ, 15, 23)
for i in range(14):
    L[i, i] = 1
    for j in range(8):
        L[i, 14 + j] = B[j, i] * M_weight

for j in range(8):
    L[14, 14 + j] = -Y_prime[j] * M_weight
L[14, 22] = W_weight

print("[*] Running LLL reduction to find Secret Polynomial errors...")
L_red = L.LLL()

x_opt = None
for row in L_red:
    if all(row[14+j] == 0 for j in range(8)):
        if row[22] == W_weight:
            x_opt = vector(ZZ, row[:14])
            break
        elif row[22] == -W_weight:
            x_opt = vector(ZZ, [-val for val in row[:14]])
            break

if x_opt is None:
    print("[-] Failed to find exact solution in LLL")
    exit(1)

Zq = Zmod(q0)
R = PolynomialRing(Zq, 'x')
x = R.gen()
S_poly = R.quotient(x**8 + 1)

b0_poly = S_poly(b0)
b0_inv = b0_poly.inverse_of_unit()
enc_bytes = bytes.fromhex(enc_flag)

# FIX QUAN TRỌNG NHẤT: Thêm .LLL() để rút ngắn không gian nhiễu
Z_ZZ = B.right_kernel().basis_matrix().LLL()
nrows = Z_ZZ.nrows()
print(f"[+] LLL Exact Match found! Starting Kernel Brute-force (dim = {nrows}) around local minima...")

def check_flag(x_cand):
    K0 = [e0, e1] + list(x_cand[:6])
    s0_k0 = [s0[i] - K0[i] for i in range(8)]
    s0_k0_poly = S_poly(s0_k0)
    
    T_poly = b0_inv * s0_k0_poly
    T_vals = T_poly.list()
    T_vals = list(T_vals) + [0]*(8 - len(T_vals))
    
    t_coeffs = [int(val) for val in T_vals]
    t_coeffs = [val - q0 if val > q0 // 2 else val for val in t_coeffs]
            
    key_bytes = b''
    for c in t_coeffs:
        key_bytes += struct.pack('<q', c)
        
    dec_bytes = bytearray()
    for i in range(len(enc_bytes)):
        dec_bytes.append(operator.xor(enc_bytes[i], key_bytes[i % len(key_bytes)]))
        
    # Lọc chuỗi: Không cần in ra toàn bộ ASCII, nếu chứa 'HCMUS' là đúng 100%
    if b"HCMUS" in dec_bytes:
        return dec_bytes
    return None

start = time.time()
# Tìm kiếm lân cận kernel 
for radius in range(5):
    print(f"[*] Searching radius {radius}...")
    for c_list in itertools.product(range(-radius, radius + 1), repeat=nrows):
        if max(map(abs, c_list)) == radius:
            x_cand = x_opt
            for i, c in enumerate(c_list):
                if c != 0:
                    x_cand = x_cand + c * Z_ZZ[i]
            
            # Cắt tỉa (Pruning) nếu vector quá lớn so với phân phối Gaussian \sigma=2
            if max(abs(v) for v in x_cand) > 30:
                continue
                
            res = check_flag(x_cand)
            if res:
                print(f"\n[+] SUCCESS! Found in {time.time() - start:.2f} seconds!")
                raw_str = res.decode('ascii', 'ignore')
                print(f"    -> RAW DECRYPTED STRING: {raw_str}")
                
                try:
                    # Tự động trích xuất Flag (Cắt bỏ rác)
                    flag_core = re.search(r'HCMUS-CTF{.*?}', raw_str).group(0)
                    # Cắt hex ở cuối (vd: flag-here-ab103 -> flag-here)
                    flag_core = re.sub(r'-[0-9a-f]+}$', '}', flag_core)
                    print(f"\n[!] FINAL FLAG: {flag_core}")
                except:
                    pass
                exit(0)

print("[-] Exhausted search space but failed to decode string.")