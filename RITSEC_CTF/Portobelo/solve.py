import socket
import json
import base64
import hashlib
from Crypto.Cipher import AES

def mul(a, b, poly):
    deg = 8
    prod = [0] * (2 * deg - 1)
    for i in range(deg):
        for j in range(deg):
            prod[i + j] = (prod[i + j] + a[i] * b[j]) % 4

    for d in range(2 * deg - 2, deg - 1, -1):
        if prod[d] != 0:
            coeff = prod[d]
            for k in range(deg + 1):
                prod[d - deg + k] = (prod[d - deg + k] - coeff * poly[k]) % 4
            prod[d] = 0
    return prod[:deg]

def kdf(secret_key, poly_coeffs, gen_coeffs):
    sk_bytes = bytes([e + 127 for e in secret_key])

    h = hashlib.shake_256(sk_bytes)
    state_bytes = h.digest(136)

    mixed = bytearray()
    for off in range(0, len(state_bytes), 8):
        block = state_bytes[off:off + 8]
        if len(block) < 8:
            block = block + bytes(8 - len(block))

        elem = [int(b) % 4 for b in block]
        product = mul(elem, gen_coeffs, poly_coeffs)
        mixed.extend(bytes(c % 256 for c in product))

    squeeze = h.digest(32)
    derived = hashlib.shake_256(bytes(mixed)).digest(32)
    return bytes(a ^ b for a, b in zip(derived, squeeze))

def solve_linear_system_mod_p(M, V, p):
    n = len(M)
    A = [row[:] + [V[i]] for i, row in enumerate(M)]
    for i in range(n):
        pivot_row = i
        while pivot_row < n and A[pivot_row][i] % p == 0:
            pivot_row += 1
        if pivot_row == n:
            raise ValueError("Matrix is singular")
        if pivot_row != i:
            A[i], A[pivot_row] = A[pivot_row], A[i]
        
        inv = pow(A[i][i], -1, p)
        for j in range(i, n + 1):
            A[i][j] = (A[i][j] * inv) % p
            
        for j in range(i + 1, n):
            factor = A[j][i]
            if factor != 0:
                for k in range(i, n + 1):
                    A[j][k] = (A[j][k] - factor * A[i][k]) % p
                
    X = [0] * n
    for i in range(n - 1, -1, -1):
        X[i] = A[i][n]
        for j in range(i + 1, n):
            X[i] = (X[i] - A[i][j] * X[j]) % p
            
    return X

def main():
    print("[*] Connecting to server...")
    s = socket.socket()
    s.connect(("portobelo.ctf.ritsec.club", 1337))
    f = s.makefile('r')
    
    banner = f.readline().strip()
    print("[*] Banner:", banner)
    
    params_line = f.readline().strip()
    params_b64 = params_line.split(" ")[1]
    params = json.loads(base64.b64decode(params_b64).decode())
    
    flag_line = f.readline().strip()
    _, ct_hex, nonce_hex, tag_hex = flag_line.split(" ")
    flag_ct = bytes.fromhex(ct_hex)
    flag_nonce = bytes.fromhex(nonce_hex)
    flag_tag = bytes.fromhex(tag_hex)
    
    ready = f.readline().strip()
    print("[*] State:", ready)
    
    p = int(params["p"])
    num_primes = len(params["primes"])
    
    print(f"[*] Extracting keys using polynomials over p...")
    
    xs = []
    x_val = 0
    while len(xs) < num_primes:
        if x_val == 2:
            x_val += 1
            continue
        xs.append(x_val)
        x_val += 1
        
    print(f"[*] Sending {num_primes} queries to evaluate polynomial...")
    query_str = "".join(f"QUERY {x}\n" for x in xs)
    s.sendall(query_str.encode())
    
    traces = []
    ops_count = None
    for _ in range(num_primes):
        res = f.readline().strip()
        parts = res.split(" ")
        ops_count = int(parts[2])
        traces.append(int(parts[3]))
        
    s.close()
    
    print(f"[*] Received all traces. Target ops_count: {ops_count}")
    print("[*] Constructing Vandermonde matrix...")
    M = []
    for x in xs:
        row = []
        x_pow = 1
        for _ in range(num_primes):
            row.append(x_pow)
            x_pow = (x_pow * x) % p
        M.append(row)
        
    print("[*] Solving linear system mod p...")
    X = solve_linear_system_mod_p(M, traces, p)
    
    # Map from modulo values back to signed small integers [-127, 128]
    sk = [c if c < p//2 else c - p for c in X]
    
    S = sum(abs(c) for c in sk)
    m = ops_count - S
    print(f"[*] Sum of absolute known coefficients: {S}")
    print(f"[*] Missing value absolute (m): {m}")
    
    print("[*] Brute-forcing the poisoned index & decrypting...")
    found = False
    for j in range(num_primes):
        if sk[j] == 0: # `j` is a potential poisoned index candidate
            for candidate in [m, -m]:
                test_sk = list(sk)
                test_sk[j] = candidate
                
                key = kdf(test_sk, params["gr48_poly"], params["gr48_generator"])
                cipher = AES.new(key, AES.MODE_GCM, nonce=flag_nonce)
                try:
                    flag = cipher.decrypt_and_verify(flag_ct, flag_tag)
                    print("\n[+] SUCCESS! Flag found:")
                    print(flag.decode('utf-8'))
                    found = True
                    break
                except ValueError: # Expected if AES tag doesn't match
                    pass
            if found:
                break
                
    if not found:
        print("[-] Could not decrypt flag.")

if __name__ == "__main__":
    main()