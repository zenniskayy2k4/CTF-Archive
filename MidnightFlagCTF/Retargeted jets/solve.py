import pwn
import hashlib

# Tham số từ server
Q = 32996877110523996683878507378655400929500725756951177508642195075022599829039
N = 32

def i2b(x):
    return x.to_bytes(32, "big")

def htag(tag, *parts):
    h = hashlib.sha256()
    h.update(tag)
    for part in parts:
        if isinstance(part, int):
            h.update(i2b(part))
        elif isinstance(part, bytes):
            h.update(len(part).to_bytes(2, "big"))
            h.update(part)
        elif isinstance(part, (list, tuple)):
            h.update(len(part).to_bytes(2, "big"))
            for x in part:
                h.update(i2b(x % Q))
        else:
            raise TypeError(type(part))
    return int.from_bytes(h.digest(), "big") % Q

def proof_chal(C, x, Y, A, B): return htag(b"chal", C, x, Y, A, B)

def ratchet_mu(x, Y, A, B):
    mu = htag(b"ratchet", x, Y, A, B)
    return mu if mu != 0 else 1

def ratchet_nu(x, Y, A, B, s, t):
    nu = htag(b"tail", x, Y, A, B, s, t)
    return nu if nu != 0 else 1

def jet_delta(x, Y, A, B, s, t): return htag(b"jet", x, Y, A, B, s, t)

# Tính trước các hệ số nhị thức
BINOM = [[0] * N for _ in range(N)]
for i in range(N):
    BINOM[i][0] = 1; BINOM[i][i] = 1
for i in range(2, N):
    for j in range(1, i):
        BINOM[i][j] = (BINOM[i - 1][j - 1] + BINOM[i - 1][j]) % Q

def vadd(a, b): return[(x + y) % Q for x, y in zip(a, b)]
def vsub(a, b): return [(x - y) % Q for x, y in zip(a, b)]
def vscale(k, a): return [(k * x) % Q for x in a]

def shift_taylor(a, delta):
    out = [0] * N
    pw = [1] * N
    for i in range(1, N): pw[i] = (pw[i - 1] * delta) % Q
    for k in range(N):
        acc = 0
        for j in range(k, N):
            acc += BINOM[j][k] * pw[j - k] * a[j]
        out[k] = acc % Q
    return out

def poly_eval(coeffs, x):
    acc = 0
    for c in reversed(coeffs): acc = (acc * x + c) % Q
    return acc

def solve():
    HOST = "dyn-02.midnightflag.fr"
    PORT = 10586

    io = pwn.remote(HOST, PORT)

    io.recvuntil(b"C = ")
    C = int(io.recvline().strip(), 16)
    io.recvuntil(b"admin_x = ")
    admin_x = int(io.recvline().strip(), 16)

    queries =[]
    
    # Chúng ta được phép truy vấn tối đa 4 lần
    for i in range(4):
        io.recvuntil(b"> ")
        io.sendline(b"1")
        io.recvuntil(b"x = ")
        
        # Đảm bảo x != admin_x
        x_val = i + 1
        if x_val == admin_x: x_val = 100 + i
            
        io.sendline(hex(x_val).encode())
        
        io.recvuntil(b"Y = ")
        Y = int(io.recvline().strip(), 16)
        io.recvuntil(b"A = ")
        A = int(io.recvline().strip(), 16)
        io.recvuntil(b"B = ")
        B = int(io.recvline().strip(), 16)
        io.recvuntil(b"s = ")
        s = int(io.recvline().strip(), 16)
        io.recvuntil(b"t = ")
        t = int(io.recvline().strip(), 16)
        io.recvuntil(b"w = ")
        w_raw = io.recvline().strip().decode().split()
        w = [int(val, 16) for val in w_raw]
        
        queries.append({
            "x": x_val, "Y": Y, "A": A, "B": B, "s": s, "t": t, "w": w
        })

    W = []; c = []
    mu = None; nu = None
    
    print("[*] Calculating W(X) from proofs...")
    for i, q in enumerate(queries):
        # Tính toán lại challenge và delta
        c_i = proof_chal(C, q["x"], q["Y"], q["A"], q["B"])
        c.append(c_i)
        
        delta_i = jet_delta(q["x"], q["Y"], q["A"], q["B"], q["s"], q["t"])
        
        # Dịch ngược về dạng W_i(X) = U_i(X) + c_i * f(X)
        shift_val = (-q["x"] - delta_i) % Q
        W_i = shift_taylor(q["w"], shift_val)
        W.append(W_i)
        
        # Bắt lại giá trị mu, nu từ các truy vấn cũ để tạo quan hệ tuyến tính
        if i == 0:
            nu = ratchet_nu(q["x"], q["Y"], q["A"], q["B"], q["s"], q["t"])
        if i == 1:
            mu = ratchet_mu(q["x"], q["Y"], q["A"], q["B"])

    # Loại bỏ đa thức U_i bằng cách giải phương trình:
    # f * (c3 - c2 - mu*c1 - nu*c0) = W3 - W2 - mu*W1 - nu*W0
    print("[*] Eliminating masking polynomials & extracting f(X)...")
    
    num_W = vsub(W[3], vadd(W[2], vadd(vscale(mu, W[1]), vscale(nu, W[0]))))
    den_c = (c[3] - c[2] - mu * c[1] - nu * c[0]) % Q
    
    inv_den = pow(den_c, -1, Q)
    f_recovered = vscale(inv_den, num_W)
    
    # Tính f(admin_x)
    ans = poly_eval(f_recovered, admin_x)
    
    print("[*] Submitting f(admin_x) to server...")
    io.recvuntil(b"> ")
    io.sendline(b"2")
    io.recvuntil(b"f(admin_x) = ")
    io.sendline(hex(ans).encode())
    
    print("\n[+] Success! Flag is:")
    print(io.recvall().decode())

if __name__ == "__main__":
    solve()