import sys
import time

# Mở rộng giới hạn parse số để không bị lỗi Python
sys.set_int_max_str_digits(1000000)

def get_flag(m_int):
    """Chuyển đổi số nguyên về chuỗi Text"""
    try:
        m_py = int(m_int)
        if m_py == 0: return b""
        length = (m_py.bit_length() + 7) // 8
        return m_py.to_bytes(length, 'big')
    except Exception:
        return b""

def boneh_durfee(e, N, ct, m, t):
    """Thuật toán Boneh-Durfee sử dụng LLL Reduction"""
    # 1. Ước lượng giới hạn các biến (X cho k, Y cho s = p+q)
    X = floor(e^0.292)
    Y = floor(3 * N^0.5)
    
    # 2. Xây dựng phương trình f(x,y) = x(A+y) + 1 = 0 mod e
    PR.<x,y> = PolynomialRing(ZZ)
    A = N + 1
    pol = x * (A + y) + 1
    
    shift_polys =[]
    
    # Thêm các đa thức dịch chuyển theo x
    for k_idx in range(m + 1):
        for i in range(m - k_idx + 1):
            shift_polys.append(x^i * pol^k_idx * e^(m - k_idx))
            
    # Thêm các đa thức dịch chuyển theo y
    for j in range(1, t + 1):
        for k_idx in range(m + 1):
            shift_polys.append(y^j * pol^k_idx * e^(m - k_idx))
            
    # Liệt kê tất cả các đơn thức (monomials)
    monomials = set()
    for p in shift_polys:
        monomials.update(p.monomials())
    monomials = sorted(list(monomials))
    
    # 3. Tạo Ma trận Lưới (Lattice)
    L = matrix(ZZ, len(shift_polys), len(monomials))
    for i, p in enumerate(shift_polys):
        for j, mon in enumerate(monomials):
            L[i, j] = p.monomial_coefficient(mon) * mon(X, Y)
            
    print(f"[*] Boneh-Durfee (m={m}, t={t}) - Ma trận kích thước: {L.nrows()}x{L.ncols()}")
    st = time.time()
    
    # 4. Thuật toán LLL thần thánh (Tối ưu hóa vector cơ sở)
    L_red = L.LLL()
    print(f"    + Hoàn thành LLL sau {time.time() - st:.2f} giây")
    
    # 5. Phục hồi đa thức từ ma trận đã giảm
    polys =[]
    for i in range(L_red.nrows()):
        if L_red[i].is_zero(): continue
        p = 0
        for j, mon in enumerate(monomials):
            p += L_red[i, j] * mon / mon(X, Y)
        polys.append(PR(p))
        if len(polys) == 2: break
        
    if len(polys) < 2: return False
    
    p1, p2 = polys[0], polys[1]
    
    # 6. Dùng Resultant để giải hệ 2 phương trình, 2 ẩn
    rr = p1.resultant(p2, y)
    
    for x0 in rr.roots(multiplicities=False):
        x0 = Integer(x0)
        if x0 != 0:
            p1_x = p1(x=x0)
            for y0 in p1_x.roots(multiplicities=False):
                y0 = Integer(y0)
                if y0 != 0:
                    k = x0
                    s = -y0
                    phi = N + 1 - s
                    
                    # 7. Kiểm tra khóa giải mã có đúng không
                    if phi > 0 and (1 + k * phi) % e == 0:
                        d = (1 + k * phi) // e
                        print(f"\n[+] BINGO!!! ĐÃ BẺ KHÓA THÀNH CÔNG! d = {d}")
                        print(f"[*] Đang giải mã ciphertext...")
                        m_val = power_mod(ct, d, N)
                        flag = get_flag(m_val)
                        print(f"\n[+] FLAG: {flag.decode('utf-8', 'ignore')}")
                        return True
    return False

def main():
    print("[*] Đang load dữ liệu từ data.txt...")
    with open("data.txt", "r") as f:
        text = f.read()
        
    N = Integer(text.split('N =')[1].split('e =')[0].strip().replace('\\', ''))
    e = Integer(text.split('e =')[1].split('ct =')[0].strip().replace('\\', ''))
    ct = Integer(text.split('ct =')[1].strip().replace('\\', ''))
    
    print(f"[*] Đã nhận diện số khổng lồ ({len(str(N))} chữ số).")
    print("[*] Kích hoạt tấn công Boneh-Durfee siêu tốc...")
    
    # Script sẽ tự động nâng mức độ LLL nếu chưa dò được
    params =[(4, 1), (5, 2), (6, 2)]
    for m, t in params:
        if boneh_durfee(e, N, ct, m, t):
            return
            
    print("[-] Vẫn chưa tìm thấy. Có thể cần tăng m, t lớn hơn hoặc bài toán này dùng Coppersmith mở rộng.")

if __name__ == "__main__":
    main()