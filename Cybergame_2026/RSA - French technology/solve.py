import string
import sys

c = 5740196029944570285461595789387642615026206835758048500685342416498085007060475130355254601538690350792607830802905
n = 17898028240830814136434787407852442663239728391134776310533753763258523791465145947321086853292608375964370070398263
e = 65537

p = 3471990687824593680273251255463630853556792715805318789409 
q = 5154975876978800665290208266910928152604080453168333003607

assert p*q == n, "Critical Error 1!"

phi = (p - 1)*(q - 1)
d = pow(e, -1, phi)

m_mod_n = pow(c, d, n)

prefixes =[b"SK-CERT{", b"sk-cert{", b"CG{", b"CyberGame{", b"flag{"]

printable_bytes = set(string.printable.encode())

for prefix in prefixes:
    prefix_val = int.from_bytes(prefix, 'big')
    prefix_len = len(prefix)
    
    # Duyệt các độ dài có thể của flag (Thường từ khoảng 49 đến 75)
    for L in range(49, 76):
        # Tính toán khoảng giá trị hợp lệ của m_real từ prefix
        min_m = prefix_val * (256 ** (L - prefix_len))
        max_m = (prefix_val + 1) * (256 ** (L - prefix_len)) - 1
        
        # Từ m_real = m_mod_n + k * n, lấy ra được min và max của k
        k_min = (min_m - m_mod_n + n - 1) // n
        k_max = (max_m - m_mod_n) // n
        
        if k_min > k_max:
            continue
            
        # Hàm DFS đi ngược từ byte cuối (LSB) lên
        def dfs(depth, k_mod):
            step = 1 << (8 * depth) # 256^depth
            
            # Tính k nhỏ nhất >= k_min và khớp với k_mod
            first_k = k_min + (k_mod - k_min) % step
            if first_k > k_max:
                return # Nhánh này đi vào bế tắc (vượt max)
                
            # Khi step >= độ lớn của vùng tìm kiếm => Lọc được chính xác 1 giá trị k duy nhất
            if step >= (k_max - k_min):
                for k_val in range(first_k, k_max + 1, step):
                    m_guess = m_mod_n + k_val * n
                    m_bytes = m_guess.to_bytes(L, 'big')
                    
                    # Xác thực flag
                    if all(b in printable_bytes for b in m_bytes):
                        print(f"\n[!] BINGO! ĐÃ TÌM THẤY FLAG:")
                        print(f"- Chiều dài: {L} ký tự")
                        print(f"- Hệ số k: {k_val}")
                        print(f"- Flag: {m_bytes.decode(errors='ignore')}")
                        sys.exit(0)
                return
                
            # Đảo modular để ép các byte sau phải là printable characters
            inv_n_next = pow(n, -1, step * 256)
            m_curr = (m_mod_n + k_mod * n) % step
            
            for char in printable_bytes:
                if depth == 0:
                    if char != ord('}'): # Flag bắt buộc kết thúc bằng }
                        continue
                
                target_m = m_curr + char * step
                next_k_mod = ((target_m - m_mod_n) * inv_n_next) % (step * 256)
                
                dfs(depth + 1, next_k_mod)

        # Kích hoạt quy trình tìm k
        dfs(0, 0)

print("[-] Không tìm thấy flag, thử gia tăng range L.")