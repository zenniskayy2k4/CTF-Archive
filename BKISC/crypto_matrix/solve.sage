from Crypto.Util.number import long_to_bytes

p = 61996545789950044511807056126248141945304434838920379595334089328489467238193

# Parse eigenvalues from hints
A1 = 60063441005095171597098858010795632629468865189663817083811738261468640425838
B1 = 18190931364402322785572512418893267163264663934344191594397727140941016963494
A2 = 1933104784854872914708198115452509315835569649256562511522351067020826812355
B2 = 22576394155028824954295303146749596176130404633621215135608577696849350286187

# MSBs hints
C0 = 504431219805193233494638855346643150
C1 = 437561477922777662981107858757923689

print("[*] Khởi tạo các trường hữu hạn...")
Fp = GF(p)
F2.<z2> = GF(p^2)

E1 = F2(A1*z2 + B1)
E2 = F2(A2*z2 + B2)

print("[*] Tính toán số mũ và phân tách GCD...")
order = p^2 - 1

# Vì ta đã biết p^2 - 1 chỉ chia hết cho 7^1 và 191^1, nên g = 1337
g = 1337
ord2 = order // g

# Tính k = 1337^31336 mod ord2 (Lưu ý: mod ord2 chứ không phải order)
k = power_mod(1337, 31337 - 1, ord2)

# Lúc này k và ord2 chắc chắn nguyên tố cùng nhau
d_k = inverse_mod(k, ord2)

print("[*] Khôi phục Eigenvalues của ma trận gốc M...")
# Tính y1 = E1^d_k. Kết quả y1 chính là L1^g
y1 = E1^d_k

print(f"[*] Đang tìm các căn bậc {g} của y1 trong GF(p^2)...")
L1_cands = y1.nth_root(g, all=True)
print(f"[+] Tìm thấy {len(L1_cands)} ứng viên cho Eigenvalue L1.")

W = 10^3 
mid_val = sum(79 * 256^i for i in range(16)) 
t1 = mid_val * W

def solve_cvp(t0, B_max, u_int):
    M = Matrix(ZZ, [
        [p, 0, 0],
        [u_int, W, 0],
        [-t0, -t1, B_max]
    ])
    cands = []
    for row in M.LLL():
        if abs(row[2]) == B_max:
            sign = 1 if row[2] == B_max else -1
            a_W_diff = row[1] * sign
            a_W = a_W_diff + t1
            if a_W % W == 0:
                cands.append(a_W // W)
    return cands

print("[*] Bắt đầu chạy LLL trên Lattice cho các ứng viên...")
for L1 in L1_cands:
    L2 = L1^p # L2 là liên hợp của L1 trong GF(p^2)
    
    try:
        T_int = Integer(Fp(L1 + L2))
        D_int = Integer(Fp(L1 * L2))
    except TypeError:
        continue # Trace và Determinant phải quy về được Fp

    u = Fp((E1 - E2) / (L1 - L2))
    v = Fp(E1 - u * L1)

    u_int = Integer(u)
    v_int = Integer(v)

    for pad_len in [41, 40]:
        mult = 10^pad_len
        B_max = 5 * 10^(pad_len-1)
        
        t0_a = (C0 * mult + B_max - v_int) % p
        t0_b = (C1 * mult + B_max) % p

        cands_a = solve_cvp(t0_a, B_max, u_int)
        cands_b = solve_cvp(t0_b, B_max, u_int)

        for a in cands_a:
            d_val = T_int - a
            if d_val < 0 or d_val >= 2^128:
                continue
                
            for b in cands_b:
                if b == 0: continue
                c_val = (a * d_val - D_int) * inverse_mod(b, p) % p
                if c_val >= 2^128:
                    continue

                try:
                    flag_inner = long_to_bytes(a) + long_to_bytes(b) + long_to_bytes(c_val) + long_to_bytes(d_val)
                    if len(flag_inner) == 64 and all(32 <= x <= 126 for x in flag_inner):
                        print(f"\n[+] Flag found: BKISC{{{flag_inner.decode()}}}")
                        import sys; sys.exit(0)
                except Exception:
                    pass