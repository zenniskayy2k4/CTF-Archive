import json
from hashlib import sha256
from Crypto.Cipher import AES

# 1. Tải dữ liệu
with open('output.json', 'r') as f:
    data = json.load(f)

spec = data['spec']
Q = spec['q']
M = spec['m']
N = spec['n']
K = spec['k']
modulus_coeffs = spec['modulus']

# 2. Thiết lập trường
Fq = GF(Q)
R.<x> = PolynomialRing(Fq)
MODPOLY = R(modulus_coeffs)
Fqm.<a> = GF(Q**M, modulus=MODPOLY)

def unpack(ints):
    res = []
    for val in ints:
        cs = [(val >> i) & 1 for i in range(M)]
        res.append(Fqm(cs))
    return res

def unpack_mat(mat_ints):
    return Matrix(Fqm, [unpack(row) for row in mat_ints])

warp = unpack_mat(data['warp'])
bolt = vector(Fqm, unpack(data['bolt']))
pegs = unpack(data['loom']['pegs'])
knot = unpack_mat(data['loom']['knot'])
shuttle = unpack_mat(data['loom']['shuttle'])

# 3. Tìm Bolt'
bolt_prime = bolt * shuttle

# 4. Áp dụng Thuật toán Welch-Berlekamp
print("[*] Building Welch-Berlekamp system...")
t = 15  # Max error rank (5 * 3)

# Lập ma trận W kích thước N x (t + 1 + K + t) = 40 x 39
W = Matrix(Fqm, N, (t + 1) + (K + t))
for i in range(N):
    # Nửa trái của ma trận cho E(x)
    for j in range(t + 1):
        W[i, j] = bolt_prime[i]**(Q**j)
    # Nửa phải của ma trận cho N(x)
    for j in range(K + t):
        W[i, t + 1 + j] = -(pegs[i]**(Q**j))

# Tìm Kernel để lấy hệ số của E(x) và N(x)
ker = W.right_kernel()
print(f"[*] Kernel dimension: {ker.dimension()}")
vec = ker.basis()[0]

E_coeffs = vec[:t+1]
N_coeffs = vec[t+1:]

# Đảm bảo E_0 khác 0 để có thể thực hiện phép chia
if E_coeffs[0] == 0:
    for b in ker.basis():
        if b[0] != 0:
            vec = b
            E_coeffs = vec[:t+1]
            N_coeffs = vec[t+1:]
            break

# 5. Truy hồi tìm thông điệp ban đầu (m_0 đến m_{K-1})
print("[*] Extracting secret via forward substitution...")
E0_inv = E_coeffs[0]**-1
m_coeffs = []

for j in range(K):
    s = Fqm(0)
    for i in range(j):
        if (j - i) <= t:
            # (c * x)^(Q^k) = c^(Q^k) * x^(Q^k) 
            s += E_coeffs[j - i] * (m_coeffs[i]**(Q**(j - i)))
    mj = (N_coeffs[j] - s) * E0_inv
    m_coeffs.append(mj)

secret_prime = vector(Fqm, m_coeffs)

# Khôi phục Secret gốc
secret = secret_prime * knot.inverse()

# 6. Lấy Flag
def pack_for_key(v):
    out = []
    for e in v:
        cs = list(e.polynomial())
        cs = [int(c) for c in cs] + [0] * (M - len(cs))
        val = 0
        for i, c in enumerate(cs):
            val |= c << i
        out.append(int(val))
    return out

secret_packed = pack_for_key(secret)
secret_bytes = b''.join(int(v).to_bytes((M + 7) // 8, 'big') for v in secret_packed)
wrap_key = sha256(secret_bytes).digest()[:16]

iv = bytes.fromhex(data['vault']['iv'])
body = bytes.fromhex(data['vault']['body'])
tag = bytes.fromhex(data['vault']['tag'])

cipher = AES.new(wrap_key, AES.MODE_GCM, nonce=iv)
flag = cipher.decrypt_and_verify(body, tag)
print(f"\nFLAG: {flag.decode()}")