def solve():
    # Bước 1: Tính n = 2^2024 mod 1000
    # Hàm pow(a, b, m) tính (a^b) % m rất nhanh bằng thuật toán bình phương và nhân
    n_mod = pow(2, 2024, 1000)
    
    # Bước 2: Tính từng thành phần của đa thức mod 1000
    # 24*G(n) = n^4 - 6n^3 + 23n^2 - 18n + 24
    
    term4 = pow(n_mod, 4, 1000)
    term3 = (6 * pow(n_mod, 3, 1000)) % 1000
    term2 = (23 * pow(n_mod, 2, 1000)) % 1000
    term1 = (18 * n_mod) % 1000
    term0 = 24
    
    # Bước 3: Cộng trừ các hạng tử lại
    # Lưu ý: Kết quả có thể âm nên ta + 1000 trước khi mod lần cuối cho an toàn
    result = (term4 - term3 + term2 - term1 + term0) % 1000
    
    print(f"Giá trị n mod 1000 là: {n_mod}")
    print(f"Ba chữ số tận cùng của 24*G(2^2024) là: {result:03d}")

if __name__ == "__main__":
    solve()