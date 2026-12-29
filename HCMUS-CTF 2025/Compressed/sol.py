import os
from math import isqrt
from Crypto.Util.number import bytes_to_long, long_to_bytes
from sage.all import ComplexField, PolynomialRing, vector, matrix, ZZ, QQ, I, round, lll, var
import itertools
import string

# Dữ liệu từ challenge
output = -5.88527593235489299068321197110162074955398163751677026348878587678198563512096561374433713065788418007265351759191254499302991113598229544074637054969362436335635557283847686469403534264062755064264226760324727413456645593770517369605939554683530971047581959142431251746289551828698583245826835298605177641733689139644823667911326192211991130712173122484560474908703443263144970675699444229343236525361018880000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e406 - 1.14510127674642293258768185812190843178685054774447478502029523908515272836942614475637089629555172451193362862404862635674340063873426115607363166955428451778942399828804765252241526029141253661800872342514586580588449781582315239548335257760382190166233624452416993114173278501704273569433411675814950741076865817726888485777410843796570593972670141659275729920647696091038639092879155858055558870844865536000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000e407*I
compressed_r = 84077755203692134399464789175892066511565940653195267224311741153937420137712

# Hàm decompress (đảo ngược hàm compress)
def decompress(c, n, memo=None):
    if memo is None:
        memo = {}
    if (c, n) in memo:
        return memo[(c, n)]
    
    if n == 1:
        if 0 <= c < 256:
            return [[c]]
        return []
    
    results = []
    # Case 1: x > y -> c = x^2 + y
    x = isqrt(c)
    for x_cand in [x, x-1, x+1]:
        if x_cand < 0:
            continue
        if x_cand * x_cand <= c < x_cand * x_cand + x_cand:
            y = c - x_cand * x_cand
            if 0 <= y < x_cand:
                left_list = decompress(x_cand, n//2, memo)
                right_list = decompress(y, n//2, memo)
                for left in left_list:
                    for right in right_list:
                        results.append(left + right)
    
    # Case 2: x <= y -> c = y^2 + y + x
    y_min = max(0, isqrt(c) - 100)
    y_max = isqrt(c) + 100
    for y_cand in range(y_min, y_max + 1):
        low = y_cand * y_cand + y_cand
        high = y_cand * y_cand + 2 * y_cand
        if low <= c <= high:
            x_val = c - y_cand * y_cand - y_cand
            if 0 <= x_val <= y_cand:
                left_list = decompress(x_val, n//2, memo)
                right_list = decompress(y_cand, n//2, memo)
                for left in left_list:
                    for right in right_list:
                        results.append(left + right)
    
    memo[(c, n)] = results
    return results

# Tìm các candidate cho mảng 32 byte
candidates = decompress(compressed_r, 32)
print(f"Found {len(candidates)} candidate(s) for the 32-byte array")

# Thiết lập trường số phức chính xác cao
C = ComplexField(2025)
output = C(output)

# Xử lý từng candidate
for idx, candidate in enumerate(candidates[:1]):  # Giới hạn chỉ xử lý candidate đầu tiên
    print(f"\nProcessing candidate {idx+1}/{len(candidates)}")
    r_bytes = bytes(candidate)
    
    # Tái tạo r1, r2
    r_val = bytes_to_long(r_bytes)
    r1_real = r_val % (256**8)
    r_val //= 256**8
    r1_imag = r_val % (256**8)
    r_val //= 256**8
    r2_real = r_val % (256**8)
    r_val //= 256**8
    r2_imag = r_val % (256**8)
    
    r1 = C(r1_real + r1_imag * I)
    r2 = C(r2_real + r2_imag * I)
    print(f"Reconstructed r1 = {r1}")
    print(f"Reconstructed r2 = {r2}")
    
    # Thử các độ dài có thể của flag
    for k in range(10, 21):  # Thử k từ 10 đến 20
        print(f"Trying k = {k}")
        
        # Tính các hệ số đa thức
        terms = []
        for i in range(k):
            term = r1**(k-1-i) * r2**i
            terms.append(term)
        
        # Xây dựng ma trận hệ số
        A_real = []
        A_imag = []
        for term in terms:
            A_real.append(term.real_part())
            A_imag.append(term.imag_part())
        
        # Ma trận A_prime (2 x 2*k)
        A_prime = []
        # Hàng 1: real coefficients cho fl, -imag coefficients cho ag
        row1 = A_real + [-x for x in A_imag]
        # Hàng 2: imag coefficients cho fl, real coefficients cho ag
        row2 = A_imag + A_real
        A_prime.append(row1)
        A_prime.append(row2)
        
        # Vector b (real và imag của output)
        b_prime = [output.real_part(), output.imag_part()]
        
        # Scale để chuyển sang số nguyên
        scale = 2**100
        A_prime_int = [[round(scale * x) for x in row] for row in A_prime]
        b_prime_int = [round(scale * x) for x in b_prime]
        
        # Xây dựng lattice
        m = 2 * k  # Số ẩn
        n = m + 2  # Kích thước lattice
        L = matrix(ZZ, n, n)
        
        # Ma trận đơn vị cho các ẩn
        for i in range(m):
            L[i, i] = 1
        
        # Thêm các phương trình
        for i in range(2):
            for j in range(m):
                L[m + i, j] = A_prime_int[i][j]
            L[m + i, m + i] = scale  # Scale cho sai số
        
        # Áp dụng LLL
        L_lll = L.LLL()
        
        # Tìm vector nghiệm
        for row in L_lll:
            # Kiểm tra xem vector có nằm trong phạm vi byte không
            if all(0 <= x <= 255 for x in row[:m]):
                fl_bytes = bytes(row[:k])
                ag_bytes = bytes(row[k:2*k])
                flag = b"HCMUS-CTF{" + fl_bytes + ag_bytes + b"}"
                
                # Kiểm tra flag hợp lệ
                if all(c in string.printable.encode() for c in flag):
                    print(f"Found flag with k={k}: {flag.decode()}")
                    exit(0)

print("No valid flag found. Try more candidates or adjust parameters.")