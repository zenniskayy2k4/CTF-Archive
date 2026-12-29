import os, hashlib, subprocess, re
from concurrent.futures import ThreadPoolExecutor

# Ép Pwntools chạy ở chế độ cơ bản nhất, sửa lỗi _curses trên WSL
os.environ['TERM'] = 'dumb'
os.environ['PWNLIB_NOTERM'] = '1'

from pwn import *
from sage.all import *

def derive(salt_hex, idx, token, n, coeff_bits, shift):
    seed = f"{salt_hex}|{idx}|{token}".encode()
    stream = hashlib.shake_256(seed).digest(4 * n + 16)
    span = 1 << coeff_bits

    coeffs =[]
    ptr = 0
    for _ in range(n):
        x = int.from_bytes(stream[ptr : ptr + 4], "big")
        ptr += 4
        coeffs.append((x % (2 * span + 1)) - span)

    pad_raw = int.from_bytes(stream[ptr : ptr + 8], "big")
    mask_raw = int.from_bytes(stream[ptr + 8 : ptr + 16], "big")
    pad = pad_raw & ((1 << shift) - 1)
    mask = mask_raw & ((1 << 48) - 1)
    return coeffs, pad, mask

def ecm_worker(n_str):
    # Mỗi luồng chạy 1000 curves, B1=250000 là mức tối ưu cho 43 chữ số
    cmd = ["ecm", "-c", "1000", "250000"]
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        out, _ = proc.communicate(input=n_str.encode())
        return out.decode()
    except Exception as e:
        return ""

def get_g(N):
    n = int(N - 1)
    # Loại bỏ các số nguyên tố nhỏ trước để nhẹ gánh cho ECM
    for p in primes(100000):
        while n % p == 0:
            n //= p
            
    workers = os.cpu_count() or 4
    print(f"[*] Đang chạy ECM Đa Luồng ({workers} Threads) để tìm g...")
    
    while True:
        # Quan trọng: Thêm \n để gmp-ecm nhận diện dòng mới và không bị lỗi "positive"
        n_str = f"{n}\n" 
        
        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures =[executor.submit(ecm_worker, n_str) for _ in range(workers)]
            
            found_any = False
            for future in futures:
                out = future.result()
                # Dùng Regex xịn để bắt chính xác kết quả
                matches = re.findall(r'Factor found[^:]*:\s*(\d+)', out, re.IGNORECASE)
                
                for num_str in matches:
                    f = int(num_str)
                    if f > 1 and n % f == 0:
                        if 140 <= f.bit_length() <= 145:
                            print(f"[+] ĐÃ TÌM THẤY g: {f}")
                            return f
                        else:
                            print(f"[*] Đã loại bỏ một factor phụ {f.bit_length()} bits...")
                            while n % f == 0:
                                n //= f
                            found_any = True
                            
            if not found_any:
                print("[!] Chưa thấy g, đang bơm thêm curve...")

def main():
    r = remote("challenge.ara-its.id", 2407)
    
    # ------------------ PHASE 1 ------------------
    r.recvuntil(b"N = ")
    N = int(r.recvline().strip())
    r.recvuntil(b"e = ")
    e = int(r.recvline().strip())
    r.recvuntil(b"d_hi = ")
    d_hi = int(r.recvline().strip())
    r.recvuntil(b"d_lo = ")
    d_lo = int(r.recvline().strip())
    
    g = get_g(N)
    if not g:
        print("[-] Không tìm được g, hãy chạy lại script!")
        r.close()
        return
        
    P = PolynomialRing(Zmod(N), 'x')
    x = P.gen()
    
    # Đa thức Monic cho Coppersmith
    inv = inverse_mod(int(2*g), int(N))
    f = x + inv
    
    print("[*] Áp dụng Coppersmith's small_roots để tìm a...")
    roots = f.small_roots(X=2**115, beta=0.45)
    if not roots:
        print("[-] Coppersmith thất bại!")
        r.close()
        return
        
    a = int(roots[0])
    p = 2*g*a + 1
    q_rsa = N // p
    assert p * q_rsa == N
    print("[+] Phân tích N thành công!")
    
    # Giải mã thử thách
    b = (q_rsa - 1) // (2*g)
    lcm = 2 * g * a * b
    d = inverse_mod(e, lcm)
    
    for i in range(3):
        r.recvuntil(b"ct_m = ")
        ct_m = int(r.recvline().strip())
        m = pow(ct_m, int(d), N)
        r.sendlineafter(b"guess = ", str(m).encode())
        
    print("[+] Đã vượt qua Phase 1!\n")
    
    # ------------------ PHASE 2 ------------------
    r.recvuntil(b"q = ")
    q_mod = int(r.recvline().strip())
    r.recvuntil(b"shift = ")
    shift = int(r.recvline().strip())
    r.recvuntil(b"n = ")
    n_val = int(r.recvline().strip())
    r.recvuntil(b"samples = ")
    samples = int(r.recvline().strip())
    r.recvuntil(b"salt = ")
    salt_hex = r.recvline().strip().decode()
    
    print(f"[*] Thông số Phase 2 LWE: q={q_mod}, n={n_val}, samples={samples}")
    
    tokens =[0] * samples
    all_coeffs =[]
    all_v_prime =[]
    
    for i in range(samples):
        r.sendlineafter(b"tune = ", str(tokens[i]).encode())
        r.recvuntil(b"echo = ")
        echo = int(r.recvline().strip())
        
        coeffs, pad, mask = derive(salt_hex, i, tokens[i], n_val, 8, shift)
        leak = echo ^ mask
        v = (leak * (1 << shift) - pad) % q_mod
        v_prime = (v + 128) % q_mod
        
        all_coeffs.append(coeffs)
        all_v_prime.append(v_prime)
        
    print("[*] Đang xây dựng Primal Lattice khôi phục Error (Phase 2)...")
    W = 128
    M2 = Matrix(ZZ, samples + n_val + 1, samples + 1)
    
    for j in range(n_val):
        for i in range(samples):
            M2[j, i] = all_coeffs[i][j]
            
    for i in range(samples):
        M2[n_val + i, i] = q_mod
        
    for i in range(samples):
        M2[n_val + samples, i] = -all_v_prime[i]
    M2[n_val + samples, samples] = W
    
    res2 = M2.LLL()
    
    E = None
    for row in res2:
        if row[samples] == W or row[samples] == -W:
            E = row
            if row[samples] == -W:
                E = -E
            break
            
    if E is None:
        print("[-] Không tìm thấy vector CVP mục tiêu")
        r.close()
        return
        
    e_prime = [E[i] for i in range(samples)]
    
    F_mod = GF(q_mod)
    mat_C = Matrix(F_mod, n_val, n_val)
    vec_R = vector(F_mod, n_val)
    
    for i in range(n_val):
        for j in range(n_val):
            mat_C[i, j] = all_coeffs[i][j]
        vec_R[i] = all_v_prime[i] + e_prime[i]
        
    B_arr = mat_C.solve_right(vec_R)
    B_list =[int(x) for x in B_arr]
    print(f"[+] Khôi phục thành công Mảng B: {B_list}")
    
    digest = hashlib.sha256(",".join(str(x) for x in B_list).encode()).hexdigest()
    r.sendlineafter(b"digest = ", digest.encode())
    
    print("\n[🎉] FLAG CỦA BẠN:")
    print(r.recvall(timeout=3).decode())

if __name__ == "__main__":
    main()